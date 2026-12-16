// SEARCHPLACE (0.10.4): the place a task names for a search's location, and the search form's place field beside the
// search words (city, ZIP, "near", "where"), which sites prefill with their default or the visitor's detected place.
// Pure: JSON in, JSON out. No page read, model, clock or state. Unknown is silent: where the engine cannot be sure which
// words of the task are the place, or which field is the place field, it fills nothing.
//
// The task's place is read from its wording, never from a list of places: words after a cue that are a name
// (capitalised words, an optional ", NV" or ", Ohio") or a postal code; lower-case words before the name that say a
// part of it ("downtown") are kept with it. The engine FILLS the task's place by itself (`strong`) only on "within N
// miles/km of X" (a name or a postal code) and on "zip code" / "postal code" followed by a 5-digit postal code. Every
// other cue ("in", "near", "nearest to", "closest to", "close to", "around", "nearby", "in X, ST", a postal code after
// another cue) cannot be told by its wording from "around Christmas", "near 20000 mAh", "in Black, XL", "close to Navy
// Blue": it is said ("the words after "in" ... may name a place"), and the search op puts it in the place box only where the
// site's own list names it (PLACEFIELD item 2: searchPlaceNamedOption, one option named by the place; else the box is put back
// and the old say stands). Whatever is filled or said, the place must be ASKED: it is read through the shared askedness answer
// (mentionUnasked in task-page-conditions.mjs, with C20 and C20c), so a place the task only reports (past), places elsewhere,
// supposes (hypothetical), removes, excludes, asks about, checks, corrects, compares (reference), exemplifies or quotes is
// no place of the task: never filled, never said as its place. Never taken at all: a place inside quotes; a negated one ("not
// in", "outside", "except"); one only mentioned (no cue before it: "the history of Boston"); an example or condition
// (the conditions-first code's B1 words, src/pure/task-page-conditions.mjs NOT_WANTED: "e.g.", "such as", "for
// example", "whether", "if", "unless"; plus "for instance"); a past mention (a sentence that says "was", "were",
// "stayed", "lived", "visited", "went", "last year", "ago", ...: not in the conditions code, added here); "-in" inside
// a compound ("Check-in", "Plug-in"); a lower-case "in" between capitalised words of one name ("Sleepless in
// Seattle", "Death in Venice"). A place never runs past the end of its sentence ("Paris. Check" is "Paris"); a dot is
// kept only inside an abbreviation ("St. Louis", "D.C."). A route ("from Boston to Denver", "between Boston and New
// York") gives no place at all. Several places (two cues, or a list "in Brooklyn, Queens, or Manhattan") are named,
// never filled. PLACECOND (0.10.4): a place the shared answer finds only conditional ("If nothing in Austin, search in
// Dallas") is no place alone, but beside an asked place it is a second place, so the asked one is not sure.
import { mentionUnasked } from './task-page-conditions.mjs';
const norm = value => String(value ?? '').normalize('NFKC').toLowerCase().replace(/[‘’ʼ]/gu, "'").replace(/\s+/gu, ' ').trim();
const plain = value => String(value ?? '').normalize('NFKC').replace(/[‘’ʼ]/gu, "'").replace(/[“”«»„]/gu, '"').replace(/\s+/gu, ' ');
const escape = text => text.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
const wordy = text => new RegExp(`(?<![\\p{L}\\p{N}])${escape(text)}(?![\\p{L}\\p{N}])`, 'u');
const q = value => JSON.stringify(value);

const CUE = /(?<![\p{L}\p{N}-])(?:nearest to|near to|closest to|close to|located in|based in|nearby|near|around|in|within \d+(?:\.\d+)? ?(?:miles?|mi|km|kilomet(?:er|re)s?) (?:of|from)|zip(?: ?code)?|postal code|post ?code)(?: ?:)? (?=\S)/giu;
// Lower-case words before a name that say which part of it ("around downtown Chicago").
const PART = /^(?:(?:downtown|uptown|midtown|central|greater|inner|old|north|south|east|west|northern|southern|eastern|western|northeast|northwest|southeast|southwest) )+/u;
const NAME_WORD = /^(?:d')?\p{Lu}[\p{L}'.-]*/u;
// The cues on which the engine fills the task's place by itself: "within N miles/km of", and "zip/postal code" with a code.
const WITHIN_CUE = /^within /iu;
const CODE_CUE = /^(?:zip(?: ?code)?|postal code|post ?code)$/iu;
// An abbreviation's dot ("St.", "Ft.", "D.C."): any other dot after a word ends the sentence.
const ABBREVIATION = /^(?:\p{Lu}\p{Ll}{0,2}\.|(?:\p{Lu}\.){2,})$/u;
// Merely mentioned: an example or a condition before the cue in its clause (B1's words) or a past mention in its sentence.
const MENTIONED = /(?<![\p{L}\p{N}])(?:whether|if|unless|e\.g\.|such as|for example|for instance)(?![\p{L}\p{N}])[^.;!?]{0,32}$/iu;
const PAST = /(?<![\p{L}\p{N}])(?:was|were|had been|stayed|lived|visited|grew up|used to|went|moved|ago|yesterday|previously|last (?:year|month|week|night|time|summer|winter|spring|fall|autumn))(?![\p{L}\p{N}])/iu;
const POSTAL = /^\d{5}(?:-\d{4})?(?![\p{L}\p{N}])/u;
// Capitalised words that end a name (a sentence's next words in a title-case task) or are never a place by themselves.
const STOP = new Set(['this', 'next', 'last', 'today', 'tomorrow', 'tonight', 'on', 'at', 'and', 'or', 'for', 'with', 'that', 'the', 'a', 'an',
  'in', 'of', 'to', 'from', 'by', 'my', 'me', 'is', 'are', 'near', 'around', 'within', 'between', 'under', 'over', 'only', 'also', 'then',
  'january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december',
  'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday', 'weekend', 'week', 'month', 'year']);
const NOT_A_PLACE = new Set(['english', 'spanish', 'french', 'german', 'italian', 'portuguese', 'chinese', 'japanese', 'korean', 'russian',
  'arabic', 'hindi', 'dutch', 'usd', 'eur', 'gbp', 'jpy', 'cad', 'aud', 'inr', 'cny', 'stock', 'store', 'person', 'english language',
  'celsius', 'fahrenheit', 'it', 'i']);
const NEGATED = /(?<![\p{L}\p{N}])(?:not|no|never|except|excluding|exclude|without|other than|instead of|rather than|avoid|outside(?: of)?|but not|anywhere but|isn't|aren't|don't|doesn't)(?![\p{L}\p{N}])[^.;!?,]{0,30}$/iu;
const ROUTE_END = String.raw`(?:\p{Lu}[\p{L}'.-]*|\d{5})`;
const ROUTES = [new RegExp(String.raw`(?<![\p{L}\p{N}])[Ff]rom (${ROUTE_END})[^.;!?]{0,60}?(?<![\p{L}\p{N}])(?:to|into) (${ROUTE_END})`, 'u'),
  new RegExp(String.raw`(?<![\p{L}\p{N}])[Bb]etween (${ROUTE_END})[^.;!?]{0,40}? (?:and|&) (${ROUTE_END})`, 'u')];
const siteWords = address => { try { return new URL(address).hostname.toLowerCase().split(/[.-]/u).filter(part => part.length > 2 && !['www', 'com', 'org', 'net', 'co', 'gov', 'edu'].includes(part)); } catch { return []; } };

// Spans inside quotes: "..." anywhere, '...' only where the quote stands apart from a word (never Macy's).
function quoted(text) {
  const spans = [];
  for (const hit of text.matchAll(/"[^"]{1,300}"/gu)) spans.push([hit.index, hit.index + hit[0].length]);
  for (const hit of text.matchAll(/(?<![\p{L}\p{N}])'[^']{1,300}?'(?![\p{L}\p{N}])/gu)) spans.push([hit.index, hit.index + hit[0].length]);
  return spans;
}

// The name (or postal code) that starts at `from`, with what follows it: null when no place starts there.
function nameAt(text, from) {
  let at = from;
  const part = PART.exec(text.slice(at));
  const qualifier = part ? part[0] : '';
  at += qualifier.length;
  const postal = POSTAL.exec(text.slice(at));
  if (postal) return { value: `${qualifier}${postal[0]}`, core: postal[0], end: at + postal[0].length, listed: false, postal: true };
  const words = [];
  let cursor = at, end = at;
  while (words.length < 5) {
    const word = NAME_WORD.exec(text.slice(cursor));
    if (!word) break;
    // A dot after a word ends the sentence, and the name with it, unless the word is an abbreviation ("St. Louis").
    const dotted = /\.$/u.test(word[0]);
    const kept = dotted && ABBREVIATION.test(word[0]);
    const bare = kept ? word[0] : word[0].replace(/[.']+$/u, '');
    if (bare.length === 0 || STOP.has(bare.replace(/[.']+$/u, '').toLowerCase())) break;
    words.push(bare);
    end = cursor + bare.length;
    cursor += word[0].length;
    if (dotted && !kept) break;
    const joint = /^ (?:(?:de|del|della|da|di|du|la|le|las|los|von|van|der|of|upon) )?(?=(?:d')?\p{Lu})/u.exec(text.slice(cursor));
    if (!joint) break;
    const after = NAME_WORD.exec(text.slice(cursor + joint[0].length));
    if (!after || STOP.has(after[0].replace(/[.']+$/u, '').toLowerCase())) break;
    if (words.length >= 4) break;
    if (joint[0].length > 1) words.push(joint[0].trim());
    cursor += joint[0].length;
  }
  if (!words.length) return null;
  const last = ABBREVIATION.test(words.at(-1)) && /\p{Lu}\.\p{Lu}/u.test(words.at(-1)) ? words.at(-1) : words.at(-1).replace(/[.']+$/u, '');
  end -= words.at(-1).length - last.length;
  words[words.length - 1] = last;
  // A name followed by a number is a size, a room, a chapter ("in Size 10"), not a place.
  if (/^ \d/u.test(text.slice(end))) return null;
  const core = words.join(' ');
  let value = `${qualifier}${core}`;
  let state = false;
  // ", NV" or ", Ohio": the name's region, when no further name follows it as a list ("Brooklyn, Queens, or Manhattan").
  const region = /^, ?(\p{Lu}{2}(?![\p{L}\p{N}.])|\p{Lu}\.\p{Lu}\.|\p{Lu}[\p{L}]+(?: \p{Lu}[\p{L}]+)?(?![\p{L}\p{N}]))/u.exec(text.slice(end));
  if (region && !STOP.has(region[1].toLowerCase()) && !/^,? ?(?:(?:and|or|&) )?(?:\p{Lu}|\d{5})/u.test(text.slice(end + region[0].length))) {
    value = `${value}, ${region[1]}`;
    state = /^(?:\p{Lu}{2}|\p{Lu}\.\p{Lu}\.)$/u.test(region[1]);
    end += region[0].length;
  }
  const listed = /^(?:, ?(?:(?:and|or) )?| (?:and|or|&) )(?:\p{Lu}|\d{5})/u.test(text.slice(end));
  return { value, core, end, listed, state };
}

export function taskPlace(text, { address } = {}) {
  const task = plain(text);
  if (!task.trim() || task.length > 4_096) return null;
  for (const route of ROUTES) {
    const hit = route.exec(task);
    if (hit && !(STOP.has(hit[1].toLowerCase()) && STOP.has(hit[2].toLowerCase()))) return null;
  }
  const quotes = quoted(task);
  const site = new Set(siteWords(address));
  const found = [], supposed = [];
  let listed = false;
  for (const cue of task.matchAll(CUE)) {
    const at = cue.index;
    if (quotes.some(([from, to]) => at >= from && at < to)) continue;
    const from = Math.max(0, ...['. ', '; ', '! ', '? '].map(mark => task.lastIndexOf(mark, at - 1) + 2));
    const ends = ['. ', ';', '!', '?'].map(mark => task.indexOf(mark, at)).filter(index => index >= 0);
    const clause = task.slice(from, at);
    if (NEGATED.test(clause) || MENTIONED.test(clause) || PAST.test(task.slice(from, ends.length ? Math.min(...ends) : task.length))) continue;
    const said = cue[0].trim().replace(/ ?:$/u, '');
    // A lower-case "in" between capitalised words of one name: a title ("Sleepless in Seattle"), not a place.
    if (/^in$/u.test(said) && /(?<![.!?;] ?|^)(?:^|[ (])\p{Lu}[\p{L}'-]* $/u.test(task.slice(from, at)) && !/^ ?\p{Lu}[\p{L}'-]* $/u.test(task.slice(from, at))) continue;
    const name = nameAt(task, at + cue[0].length);
    if (!name) continue;
    name.strong = WITHIN_CUE.test(said) || (CODE_CUE.test(said) && name.postal === true);
    name.cue = said.toLowerCase();
    const key = norm(name.core);
    if (NOT_A_PLACE.has(key) || site.has(key) || site.has(key.replace(/[^\p{L}\p{N}]/gu, '')) || key.length < 2) continue;
    if (quotes.some(([from, to]) => at + cue[0].length >= from && at + cue[0].length < to)) continue;
    // The shared askedness answer (mentionUnasked, with C20 and C20c): a place the task does not ask for (a past report, another site,
    // a hypothetical, a removal, an exclusion, a question, a check, a correction, a reference, an example, a quotation ...) is no place of the
    // task: never filled, never said as its place.
    // ("alternative" is a list of places, "in Austin or Dallas": named and never filled, as before; it is not a place unasked.)
    const unasked = mentionUnasked(task, at + cue[0].length, name.end).filter(reason => reason !== 'alternative');
    // PLACECOND (0.10.4): a place named only under a condition ("If nothing in Austin, search in Dallas") is no place by itself,
    // but beside an asked place it is a second place: the asked one is then no longer sure (below).
    const conditional = unasked.length === 1 && unasked[0] === 'conditional';
    if (unasked.length && !conditional) continue;
    const into = conditional ? supposed : found;
    into.push({ ...name, at });
    // A list of places ("in Boston, Chicago and Denver"): each is named, none is sure.
    for (let next = name, count = 0; next?.listed && count < 4; count++) {
      if (!conditional) listed = true;
      const gap = /^(?:, ?(?:and |or )?| (?:and|or|&) )/u.exec(task.slice(next.end));
      const from = gap ? next.end + gap[0].length : -1;
      next = gap ? nameAt(task, from) : null;
      if (next) into.push({ ...next, at: from });
    }
  }
  // One place said twice ("Henderson" and "Henderson, NV") is one place: its longest saying.
  const byCore = new Map();
  for (const one of found) {
    const key = norm(one.core);
    const had = byCore.get(key);
    if (!had || had.value.length < one.value.length) byCore.set(key, { ...one, strong: one.strong === true || had?.strong === true, cue: one.strong ? one.cue : had?.strong ? had.cue : one.cue });
    else if (one.strong) byCore.set(key, { ...had, strong: true, cue: one.cue });
  }
  const places = [...byCore.values()];
  if (!places.length) return null;
  // PLACECOND: a conditional place that is another place than every asked one makes the reading unsure, named in the task's
  // order; it lends the asked place neither its value nor its strength. The same place said again is no second place.
  const second = new Map();
  for (const one of supposed) if (!byCore.has(norm(one.core)) && !second.has(norm(one.core))) second.set(norm(one.core), one);
  if (second.size) return { sure: false, places: [...places, ...second.values()].sort((a, b) => a.at - b.at).slice(0, 4).map(one => one.value) };
  if (places.length > 1 || listed) return { sure: false, places: places.slice(0, 4).map(one => one.value) };
  return { sure: true, value: places[0].value, core: places[0].core, strong: places[0].strong === true, cue: places[0].cue ?? 'in' };
}

// A typed field whose own words say it takes a place.
const PLACE_WORDS = /(?<![\p{L}])(?:where|location|locations|city|town|zip|zipcode|postal|postcode|near|nearby|neighbou?rhood|area|address|destination|geo|place|region|locality|suburb)(?![\p{L}])/iu;
const NOT_PLACE_FIELD = /(?<![\p{L}])(?:e-?mail|phone|password|username|user name|first name|last name|full name|coupon|promo|card|keywords?|what)(?![\p{L}])/iu;
const TYPED = new Set(['text', 'search', 'searchbox', 'combobox', 'textbox']);
const fieldWords = field => [field?.label, field?.placeholder, field?.alias, field?.aria, ...(Array.isArray(field?.labels) ? field.labels : []),
  `${field?.name ?? ''}`.replace(/([\p{Ll}])(\p{Lu})/gu, '$1 $2').replace(/[_\-[\].]+/gu, ' ')].filter(value => typeof value === 'string').join(' ');
export function isPlaceField(field) {
  if (!field || typeof field !== 'object' || field.disabled === true || field.hidden === true || !TYPED.has(field.type ?? 'text')) return false;
  if (field.value === '[masked]' || field.sensitiveKind) return false;
  const words = fieldWords(field);
  return PLACE_WORDS.test(words) && !NOT_PLACE_FIELD.test(words);
}
const sameField = (a, b) => a === b || (a && b && a.label === b.label && (a.name ?? null) === (b.name ?? null) && (a.group ?? null) === (b.group ?? null));
const placeFieldsOf = (fields, search) => (Array.isArray(fields) ? fields : []).filter(field => !sameField(field, search) && isPlaceField(field));
// Two fields that stand together on the page: both in its search landmark, both in its header, or in one named group.
const sameSpot = (a, b) => !!a && !!b && ((a.searchLandmark === true && b.searchLandmark === true) || (a.inHeader === true && b.inHeader === true)
  || (typeof a.group === 'string' && a.group !== 'default' && a.group === b.group));
const text = value => (typeof value === 'string' ? value.replace(/\s+/gu, ' ').trim() : '');
// The field already holds the place: its words hold the place's name (or its postal code).
const holdsPlace = (holds, place) => {
  const said = norm(holds);
  const core = norm(place?.core ?? place?.value ?? place);
  return said.length > 0 && core.length > 0 && wordy(core).test(said);
};
// The look's one field that the page read of the search form names: by its name, else by its label.
function lookFieldOf(one, fields, search) {
  const pool = (Array.isArray(fields) ? fields : []).filter(field => field && !sameField(field, search) && field.disabled !== true && field.hidden !== true
    && TYPED.has(field.type ?? 'text'));
  let hits = typeof one?.name === 'string' && one.name !== '' ? pool.filter(field => field.name === one.name) : [];
  if (!hits.length) {
    const said = [one?.aria, ...(Array.isArray(one?.labels) ? one.labels : []), one?.placeholder].map(norm).filter(Boolean);
    hits = pool.filter(field => said.includes(norm(field.label)));
  }
  return hits.length === 1 ? hits[0] : null;
}

// What the search op does with the place before it sends the search, from the look it holds (`fields`, `search` the
// field its words went into) and the page read of the typed fields of that field's own form (`form`: null when not
// read). Null: nothing to do and nothing to say.
//   { act: 'fill', label, group?, value, held, from: 'op'|'task', said }   fill `label` with `value`; sent only if it took
//   { act: 'say', said }                                                    send as it is; the reply says why
//   { act: 'refuse', error, next }                                          the op's place has no sure field: send nothing
// A fill goes only into the one place field of the search field's own form (a page read that found and scoped that
// form), never a field of another form (a newsletter's ZIP), the op's place included; never when the words field is
// itself a place field (a pick-up box: its form's other place field is the drop-off); never into a field whose label
// another field of the page also answers to. The task's place is filled only when its cue is unambiguous (`strong`);
// bare "in X" is said, with the ready call.
const sharedLabel = (field, fields) => {
  const label = norm(field?.label);
  return label.length > 0 && (Array.isArray(fields) ? fields : []).some(other => other && !sameField(other, field)
    && (norm(other.label) === label || norm(other.label).includes(label) || norm(other.alias) === label));
};
export function searchPlaceStep({ text: task, address, given, search, fields, form, words } = {}) {
  const asked = typeof given === 'string' && given.trim() ? given.trim() : null;
  const place = asked === null ? taskPlace(task, { address }) : null;
  if (asked === null && place === null) return null;
  const refuse = error => ({ act: 'refuse', error: `${error}: the words are typed, nothing was sent`,
    next: 'fill the place field by its label, then press Enter in the search field; or search without place' });
  if (isPlaceField(search)) return asked !== null ? refuse('the search\'s words field is itself a place field, so the place was not put in') : null;
  let field = null, held = '', why = null, candidates = [];
  const read = !!form && form.read === true && form.scoped === true && Array.isArray(form.fields);
  if (read) {
    const inForm = form.fields.filter(one => isPlaceField({ ...one, type: one?.type ?? 'text' }));
    if (inForm.length === 1) {
      field = lookFieldOf(inForm[0], fields, search);
      held = text(inForm[0].value);
      if (!field) { why = 'the engine could not tell it apart from another field of the page'; candidates = [inForm[0].labels?.[0] ?? inForm[0].aria ?? inForm[0].placeholder].filter(Boolean); }
      else if (sharedLabel(field, fields)) { why = 'another field of the page answers to the same label'; candidates = [field.label]; field = null; }
    } else if (inForm.length > 1) {
      why = 'this search\'s form has more than one place field';
      candidates = inForm.map(one => lookFieldOf(one, fields, search)?.label).filter(Boolean);
    }
  } else if (asked === null) {
    // No page read of the search's form: the look's one place field standing with the search field is named, never filled.
    const near = placeFieldsOf(fields, search);
    if (near.length === 1 && sameSpot(search, near[0])) { why = 'the engine could not confirm that it belongs to this search'; candidates = [near[0].label]; held = text(near[0].value); }
  }
  if (asked !== null) {
    if (!read) return refuse('no place field could be confirmed beside this search field (its form could not be read)');
    if (!field) return refuse(`no place field in this search's form${why ? ` (${why})` : ''}`);
    if (norm(held) === norm(asked)) return null;
    return { act: 'fill', label: field.label, ...(field.group && field.group !== 'default' ? { group: field.group } : {}), value: asked, held, from: 'op',
      said: `put ${q(asked)} in ${q(field.label)} (${held ? `it held ${q(held)}` : 'it was empty'})` };
  }
  const holding = held ? `holds ${q(held)}` : 'is empty';
  if (!place.sure) {
    const label = field?.label ?? (candidates.length === 1 ? candidates[0] : null);
    if (label === null || place.places.some(one => holdsPlace(held, { value: one }))) return null;
    const call = field && typeof words === 'string' && words.trim() ? { op: 'search', text: words.trim(), place: '<one of these>' }
      : { op: 'fill', label, value: '<one of these>' };
    return { act: 'say', said: `${q(label)} ${holding} and was left as it is (the task has more than one set of words that may name a place: ${place.places.map(q).join(', ')}) — suggested call: ${q(call)}${call.op === 'fill' ? ', then search again' : ''}` };
  }
  const saying = place.strong ? `the task names ${q(place.value)}` : `the words after ${q(place.cue)} in the task, ${q(place.value)}, may name a place`;
  if (field) {
    if (holdsPlace(held, place)) return null;
    if (place.strong) {
      return { act: 'fill', label: field.label, ...(field.group && field.group !== 'default' ? { group: field.group } : {}), value: place.value, held, from: 'task',
        said: `put ${q(place.value)} in ${q(field.label)} (${held ? `it held ${q(held)}` : 'it was empty'}); the task names that place` };
    }
    const call = typeof words === 'string' && words.trim() ? { op: 'search', text: words.trim(), place: place.value } : { op: 'fill', label: field.label, value: place.value };
    // PLACEFIELD (0.10.4) item 2: the one place box of the form, a sure place after a weak cue: the owner may try the place against
    // the site's own list (`confirm`); it is put there only when the list names it (searchPlaceConfirmed), else this say stands.
    return { act: 'say', said: `${q(field.label)} ${holding} and was left as it is; ${saying} — suggested call: ${q(call)}${call.op === 'fill' ? ', then search again' : ''}`,
      confirm: { label: field.label, ...(field.group && field.group !== 'default' ? { group: field.group } : {}), value: place.value, core: place.core, held } };
  }
  if (!candidates.length || holdsPlace(held, place)) return null;
  const call = q({ op: 'fill', label: candidates.length === 1 ? candidates[0] : '<one of these>', value: place.value });
  return { act: 'say', said: candidates.length === 1
    ? `${q(candidates[0])} ${holding} and was left as it is (${why}); ${saying} — suggested call: ${call}, then search again`
    : `the place fields ${candidates.map(q).join(', ')} were left as they are (${why}); ${saying} — suggested call: ${call}, then search again` };
}
// Whether the fill the step asked for took, from the fill's own reply: it says filled, says nothing of an uncommitted
// value, and reads the field back holding the words typed. A field that cleared or changed them (a combobox that keeps
// only a picked suggestion) did not take.
export function searchPlaceTook(step, reply) {
  if (reply?.ok !== true || reply.filled === false || reply.committed === false) return false;
  return typeof reply.value !== 'string' || (reply.value !== '[masked]' && norm(reply.value) === norm(step?.value));
}
// PLACEFIELD item 2 (the widening): the site's own list confirms a weak-cue place when ONE option it offers is named by the
// place: its own name (its words up to the first comma) is the place's name, and, when the task gave a region (", NV",
// ", Maine"), the option's words after its name hold that region (a state's name and its postal abbreviation are one).
// The options are read from a probe that picks nothing (a fill with a pick no list has). A row drawn on two lines reads as
// one line there, so its name cannot be told from its second line: it names nothing. Several named options (a tie), a
// longer name only ("Colorado Springs"), another region only ("Portland, OR" for "Portland, Maine"), no list: null.
const STATES = { alabama: 'al', alaska: 'ak', arizona: 'az', arkansas: 'ar', california: 'ca', colorado: 'co', connecticut: 'ct', delaware: 'de',
  florida: 'fl', georgia: 'ga', hawaii: 'hi', idaho: 'id', illinois: 'il', indiana: 'in', iowa: 'ia', kansas: 'ks', kentucky: 'ky', louisiana: 'la',
  maine: 'me', maryland: 'md', massachusetts: 'ma', michigan: 'mi', minnesota: 'mn', mississippi: 'ms', missouri: 'mo', montana: 'mt', nebraska: 'ne',
  nevada: 'nv', 'new hampshire': 'nh', 'new jersey': 'nj', 'new mexico': 'nm', 'new york': 'ny', 'north carolina': 'nc', 'north dakota': 'nd',
  ohio: 'oh', oklahoma: 'ok', oregon: 'or', pennsylvania: 'pa', 'rhode island': 'ri', 'south carolina': 'sc', 'south dakota': 'sd', tennessee: 'tn',
  texas: 'tx', utah: 'ut', vermont: 'vt', virginia: 'va', washington: 'wa', 'west virginia': 'wv', wisconsin: 'wi', wyoming: 'wy', 'district of columbia': 'dc' };
const loose = value => norm(value).replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
const regionForms = region => { const one = loose(region); const abbr = Object.entries(STATES).find(([name, code]) => name === one || code === one); return abbr ? [abbr[0], abbr[1]] : [one]; };
export function searchPlaceNamedOption(confirm, probe) {
  if (!confirm || !Array.isArray(probe?.options)) return null;
  const core = loose(confirm.core ?? confirm.value);
  if (!core) return null;
  const region = loose(`${confirm.value ?? ''}`.slice(`${confirm.core ?? ''}`.length).replace(/^,/u, ''));
  const forms = region === '' ? [] : regionForms(region);
  const named = probe.options.filter(option => typeof option === 'string' && option.length > 0 && option.length < 79 && !/…$/u.test(option)
    && loose(plain(option).split(',')[0]) === core
    && (forms.length === 0 || (() => { const rest = ` ${loose(plain(option).split(',').slice(1).join(' '))} `; return forms.some(form => rest.includes(` ${form} `)); })()));
  return named.length === 1 ? named[0] : null;
}
// The picking fill that takes that option (its own words, exactly) did take it: it chose that option and the box holds it.
export function searchPlaceConfirmed(confirm, reply, option) {
  return !!confirm && typeof option === 'string' && reply?.ok === true && reply.filled !== false && reply.committed !== false
    && typeof reply.chosen === 'string' && loose(reply.chosen) === loose(option);
}
export const searchPlaceConfirmedSaid = (confirm, reply) => `put ${q(reply.chosen)} in ${q(confirm.label)} (it held ${confirm.held ? q(confirm.held) : 'nothing'}): the site's own list names the task's place, ${q(confirm.value)}`;
// TYPEAHEAD GAP 1 (0.10.4): the picking fill pressed that very option, and the page showed no proof it took it (`pressed` +
// `unconfirmed`: a site that keeps the place in a form-level field or in its script reads so). That press is said, never
// undone: the held place typed back over it would undo a choice the page may hold. Only nothing pressed, a refused pick or
// a press of another option puts the held place back.
export function searchPlacePressed(confirm, reply, option) {
  return !!confirm && typeof option === 'string' && reply?.unconfirmed === true && typeof reply.pressed === 'string'
    && loose(reply.pressed) === loose(option);
}
export const searchPlacePressedSaid = (confirm, reply) => `pressed ${q(reply.pressed)} in ${q(confirm.label)} (it held ${confirm.held ? q(confirm.held) : 'nothing'}): the site's own list names the task's place, ${q(confirm.value)}, but the page showed no sign it took the press${typeof reply.value === 'string' && reply.value !== '[masked]' ? ` (the box holds ${q(reply.value)})` : ''}: describe the field to see which place the search used`;
// The reply when it did not take: the field's value as the fill read it back, never an assumed one; nothing was sent.
export const searchPlaceNotTaken = (step, reply) => `${q(step.label)} ${typeof reply?.value === 'string' && reply.value !== '[masked]'
  ? `holds ${q(reply.value)}` : 'could not be read back'} after ${q(step.value)} was typed${reply?.error ? ` (${reply.error})` : ''}: nothing was sent`;

// Describe: the task names one place and the page's one place field holds another (a results page searched with the
// site's default city). Said beside the conditions-first line (src/pure/task-page-conditions.mjs), in its manner: what
// the page shows and the one call that changes it; never that the answer is wrong. An empty field says nothing. Bare
// "in X" is said as words that may name a place.
export function describeTaskPlace({ text: task, fields, address, search } = {}) {
  const place = taskPlace(task, { address });
  if (!place?.sure || isPlaceField(search)) return null;
  const near = placeFieldsOf(fields, search);
  if (near.length !== 1 || typeof near[0].label !== 'string' || !near[0].label) return null;
  const holds = text(near[0].value);
  if (!holds || holdsPlace(holds, place)) return null;
  const words = search && typeof search.value === 'string' && search.value !== '[masked]' ? text(search.value) : '';
  const call = words && words.length <= 200 && sameSpot(search, near[0]) ? { op: 'search', text: words, place: place.value }
    : { op: 'fill', label: near[0].label, value: place.value };
  return { kind: 'place', field: near[0].label, value: place.value, holds, call, strong: place.strong === true, cue: place.cue };
}
export function describeTaskPlaceLine(found) {
  if (!found?.call) return null;
  const saying = found.strong ? `the task names a place, ${q(found.value)}` : `the words after ${q(found.cue ?? 'in')} in the task, ${q(found.value)}, may name a place`;
  return `${saying}; this page's field ${q(found.field)} holds ${q(found.holds)} — suggested call: ${q(found.call)}${found.call.op === 'fill' ? ', then send its search' : ''}`;
}

const SEARCH_WORDS = /(?<![\p{L}])(?:search|find|look ?up|query|keywords?)(?![\p{L}])/iu;
// A place field is never the search's words field: of the fields the search's chooser could not tell apart (its
// `several`, by label), the one that is no place field, when every other one is and each label names one field of the
// look. Null otherwise: the chooser's own answer stands.
export function searchWordsField(several, fields) {
  if (!Array.isArray(several) || several.length < 2 || several.length > 6) return null;
  const look = (Array.isArray(fields) ? fields : []).filter(field => field && field.disabled !== true && field.hidden !== true && TYPED.has(field.type ?? 'text'));
  const named = several.map(label => look.filter(field => norm(field.label) === norm(label)));
  if (named.some(list => list.length !== 1)) return null;
  const words = named.map(list => list[0]).filter(field => !isPlaceField(field));
  // A place candidate that says search words of its own ("Search locations", "Find a store") is a search too: the
  // chooser's refusal stands.
  if (named.some(list => isPlaceField(list[0]) && SEARCH_WORDS.test(fieldWords(list[0])))) return null;
  return words.length === 1 ? words[0] : null;
}
