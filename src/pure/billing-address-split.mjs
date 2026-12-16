// FRICTION23 (the owner's mail report of 4 Dec 2026, item 2: "the Chase card stores its billing address as one field
// (can't fill street/ZIP boxes)"). A card keeps its billing address as ONE text. A form asks for it in parts. This reads
// the one text into an address's own parts, for the boxes a form shows; the fill (src/apc-broker-autofill-port.mjs) asks
// it at the moment it writes, and nothing is saved.
//
// It answers only where the text splits PLAINLY, and null everywhere else: a wrong part typed into a payment form is
// worse than a box left for the agent, which may read the whole address and type it (the routing seat's ruling of 5 Dec:
// United States and Canada shapes, everything else fails closed).
//
// How a text is read. Lines, then commas inside each line; empty pieces dropped.
//   - The postal code ends the last piece, or the piece before a last piece that is a country (its name or its code).
//     United States: five digits, or five and four. Canada: A1A 1A1 (the space optional).
//   - The state stands before the postal code: in the same piece ("IL 62704"), as the piece before it ("Springfield, IL,
//     62704"), or after the city with no comma ("Springfield IL 62704", "New York New York 10001"). It must be a state of
//     the postal code's country (a US state or DC for a ZIP, a province for a Canadian code), by code or by name, and it
//     is answered as the text writes it.
//   - The city is the words before the state, or the piece before it.
//   - What stands before the city is the street: one piece (line 1) or two (line 1, line 2). Line 1 holds a digit and a
//     letter: a house or a box number with its street. A first line without a digit is a name written first, and
//     nothing is answered. Of TWO pieces, the first starts with the house number (or is a box or a route line) and the
//     second is a unit ("Suite 200", "Apt 4B", "#5", "bureau 300"): a unit, a company or a name written FIRST ("Suite
//     400, 12 Main St", "ACME 2000 Inc, 12 Main St"), or a number cut from its street ("1234, rue ..."), answers nothing
//     (the non-author review's F2: each put the wrong words in line 1).
//   - The postal code is the state's own: a ZIP's first three digits lie in that state's range, a Canadian code's first
//     letter is that province's. "Baja California 22000" is no Californian address and "Milano MI 20121" no Michigan
//     one (the review's F2: a Mexican and an Italian text were split as American).
// The state is answered by its code where the text writes a code ("D.C." and "il" are "DC" and "IL"), else by its name as
// written, without brackets; a Canadian postal code as "A1A 1A1" (the review's F5: "(Québec)" and "D.C." went into a text
// box as written). The country is the text's own or '': never guessed from the state.
//
// The states and the countries are the dropdown rule's own tables (src/pure/select-option-match.mjs), asked through the
// rule itself, so the two can never disagree on what "ON" or "Georgia" means: a state this answers is a state the same
// rule then finds in the form's state dropdown.
import { matchSelectOption } from './select-option-match.mjs';

export const BILLING_SPLIT_MAX = 512;
const US_POSTAL = /^\d{5}(?:-\d{4})?$/u;
const CA_POSTAL = /^[A-Za-z]\d[A-Za-z][ -]?\d[A-Za-z]\d$/u;
// The postal code at a piece's end, with the words before it.
const POSTAL_AT_END = /^(.*?)(?:^|[\s,])(\d{5}(?:-\d{4})?|[A-Za-z]\d[A-Za-z][ -]?\d[A-Za-z]\d)$/u;

// The dropdown rule as the one table. A country: the words chosen from a list that holds them beside an option that means
// nothing. A state OF A COUNTRY: the words chosen from that country's list of two-letter codes in the ISO form ("US-IL"),
// which the rule reads as a state only where that country has it; so "ON" and "Ontario" are no state of the United
// States, and "WA" in the United States is Washington, never Western Australia.
const chosen = (options, words, kind, country) => (typeof words === 'string' && words.length > 0 && words.length <= 64
  ? matchSelectOption(options, words, kind, { steps: ['meaning'], ...(country ? { country } : {}) }) : null);
const NOTHING = { value: '#', text: 'zzzz qqqq' };
const LETTERS = [...'ABCDEFGHIJKLMNOPQRSTUVWXYZ'];
const CODES = LETTERS.flatMap(first => LETTERS.map(second => first + second));
const listOf = land => CODES.map(code => ({ value: `#${code}#`, text: `${land}-${code}` }));
const STATE_LISTS = { US: listOf('US'), CA: listOf('CA') };
// The state's code in that country ("IL" for "IL", "Illinois" and "illinois"), or null. A two-letter code asks one
// option; a name is first asked whether it is a state anywhere (cheap), and only then which of the country's it is.
const stateCode = (words, land) => {
  if (/^[A-Za-z]{2}$/u.test(words ?? '')) {
    const code = words.toUpperCase();
    return chosen([{ value: '#a#', text: `${land}-${code}` }, NOTHING], words, 'state', land)?.state === 'chosen' ? code : null;
  }
  if (chosen([{ value: '#a#', text: words }, NOTHING], words, 'state', land)?.state !== 'chosen') return null;
  const found = chosen(STATE_LISTS[land], words, 'state', land);
  return found?.state === 'chosen' && Number.isSafeInteger(found.index) ? CODES[found.index] : null;
};
// A ZIP's first three digits, by state (the Postal Service's own allocation; the forces' AA, AE and AP and the
// territories with theirs), and a Canadian code's first letter, by province.
const ZIP3 = Object.freeze({ AL: '350-369', AK: '995-999', AZ: '850-865', AR: '716-729', CA: '900-961', CO: '800-816', CT: '060-069', DE: '197-199',
  DC: '200 202-205 569', FL: '320-349', GA: '300-319 398-399', HI: '967-968', ID: '832-838', IL: '600-629', IN: '460-479', IA: '500-528', KS: '660-679',
  KY: '400-427', LA: '700-714', ME: '039-049', MD: '206-219', MA: '010-027 055', MI: '480-499', MN: '550-567', MS: '386-397', MO: '630-658', MT: '590-599',
  NE: '680-693', NV: '889-898', NH: '030-038', NJ: '070-089', NM: '870-884', NY: '005 063 100-149', NC: '270-289', ND: '580-588', OH: '430-459',
  OK: '730-749', OR: '970-979', PA: '150-196', RI: '028-029', SC: '290-299', SD: '570-577', TN: '370-385', TX: '733 750-799 885', UT: '840-847',
  VT: '050-054 056-059', VA: '201 220-246', WA: '980-994', WV: '247-268', WI: '530-549', WY: '820-831 834',
  PR: '006-007 009', VI: '008', GU: '969', MP: '969', AS: '967', FM: '969', MH: '969', PW: '969', AA: '340', AE: '090-098', AP: '962-966' });
const POSTAL_LETTERS = Object.freeze({ NL: 'A', NS: 'B', PE: 'C', NB: 'E', QC: 'GHJ', ON: 'KLMNP', MB: 'R', SK: 'S', AB: 'T', BC: 'V', NT: 'X', NU: 'X', YT: 'Y' });
const postalFits = (land, code, postal) => {
  if (land === 'CA') return (POSTAL_LETTERS[code] ?? '').includes(postal[0].toUpperCase());
  const three = Number(postal.slice(0, 3));
  return (ZIP3[code] ?? '').split(' ').filter(Boolean).some(range => { const [from, to = from] = range.split('-').map(Number); return three >= from && three <= to; });
};
// A street's first piece of two: it starts with its number, or is a box or a route line. Its second piece: a unit.
// A street line of the United States or Canada starts with its house number (a digit; a grid number, "W180N8085"; a
// number word, "One Microsoft Way"), or is a box or a route line. A street line that starts with anything else ("Via
// Belenzani 1", "Suite 400 12 Main St") is no such address: nothing is answered (the verify of 90ffa3781: an Italian
// address read as Tennessee's).
const FIRST_OF_TWO = /^(?:\d|[nsew]\d|(?:one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve)\b|p\.?\s?o\.?\s?box\b|post office box\b|(?:rr|hc|psc)\s?\d|rural route\b|unit \d+ box\b)/iu;
const UNIT = /^(?:#\s?\w|(?:apt|apartment|suite|ste|unit|fl|floor|bldg|building|rm|room|pmb|lot|dept|department|trlr|trailer|spc|space|ph|penthouse|bsmt|basement|lbby|lobby|lowr|lower|uppr|upper|frnt|front|rear|ofc|office|hngr|hangar|pier|slip|stop|p\.?\s?o\.?\s?box|app|appt|appartement|bureau|unite|unité|etage|étage|local|porte)\b\.?(?:\s|$|#))/iu;
const UNIT_BEFORE_CITY = /^(?:#\s?\w*\d|(?:apt|apartment|suite|ste|unit|bldg|building|fl|floor|rm|room|pmb|lot|spc|space|trlr|trailer|app|appt|bureau)\b\.?\s?#?\s?[\w-]*\d)/iu;
// (The verify of 90ffa3781, F1: a unit or a number written AFTER the city, "Springfield #5", "Springfield Apt 5",
// "Springfield Suite B", "Springfield 5". A city does not end with a number, with "#" and a mark, or with a unit word and
// its mark; "100 Mile House", "Twentynine Palms" and "Upper Darby" end with none.)
const UNIT_AFTER_CITY = /(?:(?:^|\s)#\s?[\w-]+|(?:^|\s)(?:apt|apartment|suite|ste|unit|bldg|building|fl|floor|rm|room|pmb|lot|spc|space|trlr|trailer|app|appt|bureau)\b\.?\s?#?\s?[\w-]{1,6}|(?:^|\s)[\w-]*\d[\w-]*)$/iu;
const isCountry = words => chosen([{ value: '#a#', text: words }, NOTHING], words, 'country', null)?.state === 'chosen';
// Whether a country the text names is the postal code's own.
const isLand = (words, land) => chosen([{ value: '#a#', text: words }, NOTHING], land, 'country', null)?.state === 'chosen';

/**
 * One saved billing address text as an address's parts, or null where it does not split plainly.
 * @param {unknown} text
 * @returns {null | Readonly<{'address line 1': string, 'address line 2': string, city: string, state: string, 'postal code': string, country: string}>}
 */
export function splitBillingAddress(text) {
  if (typeof text !== 'string' || text.length > BILLING_SPLIT_MAX) return null;
  const pieces = text.split(/\r?\n/u).flatMap(line => line.split(',')).map(piece => piece.replace(/\s+/gu, ' ').trim()).filter(Boolean);
  if (pieces.length < 2 || pieces.length > 7) return null;
  // The postal code: at the end of the last piece, or of the piece before a last piece that is a country.
  let country = '';
  let found = POSTAL_AT_END.exec(pieces.at(-1));
  if (!found) {
    if (pieces.length < 3 || !isCountry(pieces.at(-1))) return null;
    country = pieces.pop();
    found = POSTAL_AT_END.exec(pieces.at(-1));
    if (!found) return null;
  }
  const postal = found[2];
  const land = US_POSTAL.test(postal) ? 'US' : CA_POSTAL.test(postal) ? 'CA' : null;
  // A country the text names must be the postal code's own: a five-digit code of another country is not read as a ZIP.
  if (land === null || (country !== '' && !isLand(country, land))) return null;
  pieces.pop();
  // The state, and the city where it shares the state's piece.
  let before = found[1].trim();
  if (before === '') {
    if (!pieces.length) return null;
    before = pieces.pop();
  }
  // The whole of it is the state ("IL", "West Virginia"), or its last words are and the words before them are the city
  // ("Springfield IL", "New York New York": the longest run of last words that is a state). Where both read and name
  // the SAME state ("Washington DC": the district's own name, and Washington in DC), the text wrote a city and a state.
  let state = null, city = '', code = null;
  const words = before.split(' ');
  const whole = stateCode(before, land);
  let tail = null;
  for (let take = Math.min(4, words.length - 1); take >= 1 && tail === null; take -= 1) {
    const found = stateCode(words.slice(-take).join(' '), land);
    if (found !== null) tail = { take, code: found };
  }
  if (whole !== null && tail?.code !== whole) { state = before; code = whole; }
  else if (tail !== null) { state = words.slice(-tail.take).join(' '); city = words.slice(0, -tail.take).join(' '); code = tail.code; }
  else return null;
  // The postal code is that state's own.
  if (!postalFits(land, code, postal)) return null;
  // By its code where the text writes a code, else its name without brackets.
  const letters = state.normalize('NFKC').replace(/[^\p{L}]+/gu, '');
  state = letters.length === 2 && letters.toUpperCase() === code ? code : state.normalize('NFKC').replace(/^[\s([{]+|[\s)\]}.,]+$/gu, '');
  if (city === '') {
    if (!pieces.length) return null;
    city = pieces.pop();
  }
  // A city is words, not a number and not a second postal code.
  if (!/\p{L}/u.test(city) || POSTAL_AT_END.test(city)) return null;
  // (The second review: "12 Main St, Apt 5 Springfield, IL 62704" has its unit before the city with no comma. A city
  // that starts with a unit and its number is no city; "Upper Darby", "Front Royal" and "100 Mile House" are.)
  if (UNIT_BEFORE_CITY.test(city) || UNIT_AFTER_CITY.test(city)) return null;
  // The street: one piece, or two (its number first, then a unit).
  // (Its number is a digit, or a number word at its start: "One Microsoft Way".)
  if (pieces.length < 1 || pieces.length > 2 || !/\p{L}/u.test(pieces[0])
    || !(/\d/u.test(pieces[0]) || /^(?:one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve)\s/iu.test(pieces[0]))) return null;
  if (!FIRST_OF_TWO.test(pieces[0])) return null;
  if (pieces.length === 2 && !UNIT.test(pieces[1])) return null;
  const code6 = land === 'CA' ? postal.toUpperCase().replace(/[ -]/gu, '') : null;
  return Object.freeze({ 'address line 1': pieces[0], 'address line 2': pieces[1] ?? '', city, state,
    'postal code': code6 ? `${code6.slice(0, 3)} ${code6.slice(3)}` : postal, country });
}

// The parts a form's boxes ask for, by the box's autofill name; `street-address` is one box for the whole street.
export const BILLING_SPLIT_PARTS = Object.freeze({
  'street-address': 'street address', 'address-line1': 'address line 1', 'address-line2': 'address line 2',
  'address-level2': 'city', 'address-level1': 'state', 'postal-code': 'postal code', country: 'country', 'country-name': 'country',
});
/** The part ONE pinned box takes of a card's billing address (the non-author review's F1): by the broker's box reader first
 *  (its autofill name, `box.token`), else by the page evidence's reading of the box's own words (`said`). Answers
 *  `{ part, lines }`; `{ part: null }` for a box that asks for several parts at once or a part no split gives (nothing is
 *  written there); or null for a box that asks for no part of an address, which takes the text as it is. */
export function billingBoxPart(box, said) {
  if (box && typeof box.token === 'string' && Object.hasOwn(BILLING_SPLIT_PARTS, box.token)) {
    return { part: BILLING_SPLIT_PARTS[box.token], lines: box.lines === true, ...(box.token === 'country-name' ? { countryName: true } : {}) };
  }
  // (A box the box reader calls a company's or a person's name: no part of an address; nothing is written there.)
  if (box && ['organization', 'name', 'given-name', 'additional-name', 'family-name'].includes(box.token)) return { part: null, lines: false };
  // ('address': the box asks for an address whole, no one part of it.)
  if (typeof said !== 'string' || said === '' || said === 'address') return null;
  return { part: Object.values(BILLING_SPLIT_PARTS).includes(said) ? said : null, lines: false };
}
/** The country a split text's postal code belongs to ('US' or 'CA'), or null where the text does not split: what its state is a state of. */
export function billingAddressCountryCode(text) {
  return billingCountryOfSplit(splitBillingAddress(text));
}
/** The same two answers from a split already made (a fill splits its card's text once): the land, and one box's words. */
export const billingCountryOfSplit = split => (split === null || typeof split !== 'object' ? null : US_POSTAL.test(split['postal code']) ? 'US' : 'CA');
export function billingPartOfSplit(split, part, { countryName = false } = {}) {
  if (split === null || typeof split !== 'object' || !Object.values(BILLING_SPLIT_PARTS).includes(part)) return null;
  if (part === 'street address') return [split['address line 1'], split['address line 2']].filter(Boolean).join('\n');
  // (The routing seat's ruling 1 on seal request 1, 5 Dec 2026: a country box takes the postal code's own land where the
  // text names no country. A Canadian code written beside a page's default "United States" was sent as a US address. The
  // split itself still answers the text's own country or none; a box that asks for the country's name gets the name.)
  if (part === 'country' && split.country === '') return countryName ? { US: 'United States', CA: 'Canada' }[billingCountryOfSplit(split)] : billingCountryOfSplit(split);
  return split[part];
}
/** FRICTION23 D9 (the routing seat's ruling (a), 5 Dec 2026; round 2, the verify's F1): the texts ONE row writes of a one-line
 *  billing address, for the owner's reply scrub: `part` is the part that row's box takes ('postal code', 'city', 'address
 *  line 1', 'address line 2', or 'street address': the street on its lines, on one line, and each line). A ZIP-only fill
 *  answers the ZIP alone. [] for the state and the country (the routing seat's R1: never scrub secrets; "Nevada" and
 *  "United States" are in every list on every site), for a part the text lacks, for a text that does not split, and for
 *  no part named. The whole text is never among them. */
export function billingScrubParts(text, part) {
  if (typeof text !== 'string' || !['street address', 'address line 1', 'address line 2', 'city', 'postal code'].includes(part)) return [];
  const split = splitBillingAddress(text);
  if (split === null) return [];
  const written = billingPartOfSplit(split, part);
  if (typeof written !== 'string') return [];
  const texts = part === 'street address' ? [written, written.replace(/\n/gu, ', '), ...written.split('\n')] : [written];
  return [...new Set(texts.map(item => item.trim()))].filter(item => item !== '' && item !== text.trim());
}
/** The words one box takes from a split ('' where the address has no such part), or null where the text does not split. */
export function billingAddressPart(text, part, options) {
  return billingPartOfSplit(splitBillingAddress(text), part, options);
}
