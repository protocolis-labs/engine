// ENTRYHINTS1112 part 1 (the Advisor's plan of 11 Dec 2026, sections 4.1, 5, 5.7 and 6): the pure rules of a site's map
// for agents. The owner, 11 Dec ~12:40Z: "why not when a agent gets to a site cant it recieve subdomain list in
// completion so it skips the full trip the the agent can choose order page directly?"
//
// One map per site (the registrable site: its subdomains belong to it). It holds the addresses where work starts, each
// with the words that name it, the kind of work, the sources that reported it, and this installation's own
// confirmations and misses. Every source (the engine's own runs here; the site's files, its code and traffic, probing,
// outside indexes and other installations in the later parts) reports through ONE shape:
//
//   collect({ site, session, budget, known }) -> [{ url | search, words, from, kind?, evidence? }]
//
// and the store folds what they report with `foldSiteMap`. Nothing here reads a clock, a disk or a page.
import { savedAddress } from './saved-address.mjs';
import { siteOfAddress } from './task-scope.mjs';
import { taskLinkWords } from './task-links.mjs';

const DAY = 86_400_000;
export const SITE_MAP_V1 = Object.freeze({
  schema: 'apc-site-map.v1',
  // The plan's section 6 (5,000 addresses a site, least recently useful dropped) and 4.1 / 4.2 as ruling 211 set them
  // (12 on arrival, 50 asked, 100 subdomains). `rerank`: how many candidates the bundled embedding model reorders.
  addresses: 5_000, arrival: 12, request: 50, words: 120, parameters: 8, searches: 4, subdomains: 100, rerank: 32,
  // A query value that says WHICH page this is (index.php?route=checkout/cart) is part of the address: at most `query`
  // of them, each under a structural name; every other value is dropped as before. `readKeys`: source names a map dates.
  query: 4, readKeys: 32,
  // The order of section 5.7; also the closed set a source may name itself by.
  sources: Object.freeze(['learned', 'page', 'site', 'app', 'probe', 'index', 'shared']),
  // Section 6: `site` and `index` entries are read again after 7 days, `probe` after 30; `learned` does not expire.
  refreshMs: Object.freeze({ site: 7 * DAY, index: 7 * DAY, probe: 30 * DAY }),
  // The own-evidence gate for a direct landing (part 6, tier 1): 2 confirmations at rate 0.8 (GLM worker 3's ruling of
  // 11 Dec 14:13Z; parts 1 and 6 share this one gate). An entry leads the list from its first confirmation (row 1) and
  // stops leading once it has `misses` misses and its rate is under `rate` (row 6).
  gate: Object.freeze({ confirmations: 2, rate: 0.8, misses: 2 }),
  // "Last seen" moves in steps of an hour: an address seen again on every look changes nothing, so nothing is rewritten.
  seenStepMs: 3_600_000,
});

// Section 5.7: the closed set of kinds, each with the words that name it. The words are whole words of a task, a
// link's name or a path, lower case, in the languages the engine's sign-in vocabulary covers. Ruling 211: a kind is
// also named by a PHRASE ("sign in", "log in", "check out"), and the bare words `log` and `sign` name nothing (a travel
// log, signage). Three words the review listed are kept as phrases only, because alone they name too much: `table` (a
// pricing table), `manage` and `join` ("join our team" is a careers link on most sites).
const KIND_WORDS = Object.freeze({
  order: 'order orders ordering reorder delivery takeout takeaway pickup menu catering curbside carryout food eat deals offers pedido pedir pedidos commander commande bestellen bestellung ordina ordinare encomendar',
  buy: 'buy shop store purchase checkout comprar tienda acheter boutique kaufen einkaufen acquista loja',
  book: 'book booking reserve reservation reservations appointment schedule checkin boarding flights hotels tickets itinerary reservar reserva réserver réservation buchen buchung termin prenota prenotare agendar',
  // F7 (ROW36C): its OWN kind, listed before `sign in` so that where a word could read as either, this one is taken. These
  // were `sign in` words, so a site's "Sign Up Now" link ranked FIRST for a sign-in goal (36c: ESPN, rank 1, above the real
  // Log In) and a registration page could be landed on for a person who already has an account.
  'sign up': 'signup register registration',
  // F6 (ROW36C): `accounts.` joins `login.`, `signin.` and `auth.` as a host label that names the kind. A word, not a
  // site: kindsOfWords reads it wherever an address is read. The probe's own subdomain list is NOT extended by it: that
  // would send new requests.
  'sign in': 'signin login logon accounts sso auth oauth iniciar sesión acceder connexion connecter anmelden anmeldung einloggen accedi entrar',
  account: 'account profile settings preferences billing dashboard portal console rewards loyalty membership subscription cancel invoices receipts payments cuenta perfil compte profil konto einstellungen conta',
  cart: 'cart basket bag carrito cesta panier warenkorb carrello carrinho',
  track: 'track tracking shipment trace status seguimiento rastrear suivi suivre sendungsverfolgung verfolgen traccia rastreio',
  search: 'search find lookup buscar búsqueda rechercher recherche suchen suche cerca pesquisar',
  contact: 'contact contacto contactar contacter kontakt contatti contato',
  support: 'support help faq returns refund ayuda soporte aide assistance hilfe aiuto assistenza ajuda suporte',
  pricing: 'pricing prices price plans rates quote upgrade enterprise trial demo precios tarifas tarifs prix preise prezzi preços',
  locations: 'locations location stores branches nearby hours tiendas ubicaciones magasins filialen standorte negozi lojas',
  docs: 'docs documentation api developer developers reference sdk changelog',
});
const KIND_PHRASES = Object.freeze({
  order: ['order online', 'order now', 'order ahead', 'start order', 'start an order'],
  buy: ['check out', 'gift card', 'gift cards'],
  book: ['check in', 'book now', 'book a table', 'reserve a table', 'manage booking', 'manage my booking', 'manage reservation', 'manage my reservation'],
  // F7 (ROW36C): the phrases of making an account, taken out of `sign in`.
  'sign up': ['sign up', 'create account', 'create an account', 'join now', 'become a member'],
  'sign in': ['sign in', 'log in', 'log on', 'sign on', 'single sign on'],
  account: ['my account', 'my orders', 'cancel subscription', 'manage subscription', 'order history'],
  track: ['track order', 'track my order', 'track an order', 'order status', 'where is my order'],
  locations: ['find a store', 'store locator', 'find a location', 'find us', 'opening hours'],
  contact: ['contact us', 'get in touch'],
  support: ['help center', 'help centre', 'customer service'],
});
export const SITE_MAP_KINDS = Object.freeze(Object.keys(KIND_WORDS));
const KIND_OF_WORD = new Map(), KIND_OF_PHRASE = new Map();
for (const [kind, words] of Object.entries(KIND_WORDS)) for (const word of words.split(' ')) if (!KIND_OF_WORD.has(word)) KIND_OF_WORD.set(word, kind);
for (const [kind, phrases] of Object.entries(KIND_PHRASES)) for (const phrase of phrases) if (!KIND_OF_PHRASE.has(phrase)) KIND_OF_PHRASE.set(phrase, kind);
const PHRASE_WORDS = Math.max(...[...KIND_OF_PHRASE.keys()].map(phrase => phrase.split(' ').length));

const lexical = text => `${text ?? ''}`.normalize('NFKC').toLowerCase().match(/[\p{L}\p{N}][\p{L}\p{N}\p{M}]*/gu) ?? [];
// A path's words and the words of the query values the address keeps (route=checkout/cart names a checkout and a cart).
const pathWords = address => { try { const parsed = new URL(address); return lexical(`${decodeURIComponent(parsed.pathname)} ${[...parsed.searchParams.values()].join(' ')}`); } catch { return []; } };
const hostWords = address => { try { return lexical(new URL(address).hostname.split('.').slice(0, -1).join(' ')).filter(word => word !== 'www'); } catch { return []; } };

// The kinds a text names, in the order its words name them; `kindOfWords` is the first. At each word the longest
// phrase that starts there is taken before the word itself ("order status" is tracking, not ordering).
export function kindsOfWords(text) {
  const kinds = [], words = lexical(text);
  for (let at = 0; at < words.length; at += 1) {
    let kind = null;
    for (let length = Math.min(PHRASE_WORDS, words.length - at); length >= 2 && kind === null; length -= 1) {
      kind = KIND_OF_PHRASE.get(words.slice(at, at + length).join(' ')) ?? null;
      if (kind !== null) at += length - 1;
    }
    kind ??= KIND_OF_WORD.get(words[at]) ?? null;
    if (kind !== null && !kinds.includes(kind)) kinds.push(kind);
  }
  return kinds;
}
export const kindOfWords = text => kindsOfWords(text)[0] ?? null;

// DIRECT LANDING, affirmative fit (the owner's ask via the Advisor, 13 Dec 01:42Z, row; 36c at
// 8455edf18: 4 of 7 automatic jumps went to the wrong page). The kind vocabulary above is broad on purpose: it ORDERS the
// offers, where a related page (deals, a catering site, a menu) is a useful suggestion. An automatic JUMP needs more: the
// page must be the immediate action itself. So, for landing only:
//   - a kind's RELATED words (pages ABOUT the topic, not the action) never affirm it: for `order`, deals, offers, catering,
//     menu, food and eat. Every other word of every kind affirms as before;
//   - an order word that refers to EXISTING orders (my, existing, past, previous, recent or view before order(s)) names the
//     account, not a new order: "sign in to view existing orders" is not "start an order".
// Words, not sites. kindsOfWords (offers and ranking) is unchanged.
const LANDING_RELATED = Object.freeze({ order: new Set(['menu', 'food', 'eat', 'deals', 'offers', 'catering']) });
// A word negated by the text ("pickup, not delivery"; "without delivery") is EXCLUDED: never an affirmation, and for a
// fulfillment mode a conflict (a reviewer's CANNOT on 3ee734f15). A negator up to two words before it.
const NEGATORS = new Set(['not', 'no', 'without', 'never', 'except', 'excluding', 'nor', 'instead']);
const negatedAt = (words, at) => NEGATORS.has(words[at - 1]) || NEGATORS.has(words[at - 2]);
// Negation SCOPE ends at a clause boundary (a reviewer's CANNOT on 1772c251b): "No delivery. Pickup please." negates
// delivery only. A text is read clause by clause, split at . ! ? ; : , and a spaced or long dash; a phrase never spans two.
const clausesOf = text => `${text ?? ''}`.normalize('NFKC').split(/[.!?;:,\u3002\uff01\uff1f]+|\s[-\u2013\u2014]+\s|[\u2013\u2014]/u)
  .map(clause => lexical(clause)).filter(words => words.length > 0);
const HISTORY_PHRASES = new Map(['my', 'existing', 'past', 'previous', 'recent', 'view', 'view my']
  .flatMap(lead => ['order', 'orders'].map(noun => [`${lead} ${noun}`, 'account'])));
const HISTORY_WORDS = Math.max(...[...HISTORY_PHRASES.keys()].map(phrase => phrase.split(' ').length));
export function affirmedKindsOfWords(text) {
  const kinds = [];
  for (const words of clausesOf(text)) for (let at = 0; at < words.length; at += 1) {
    let kind = null;
    const first = at;
    for (let length = Math.min(Math.max(PHRASE_WORDS, HISTORY_WORDS), words.length - at); length >= 2 && kind === null; length -= 1) {
      const phrase = words.slice(at, at + length).join(' ');
      kind = HISTORY_PHRASES.get(phrase) ?? KIND_OF_PHRASE.get(phrase) ?? null;
      if (kind !== null) at += length - 1;
    }
    if (kind === null) {
      const word = KIND_OF_WORD.get(words[at]) ?? null;
      kind = word !== null && LANDING_RELATED[word]?.has(words[at]) ? null : word;
    }
    if (kind !== null && negatedAt(words, first)) continue;   // a negated kind affirms nothing
    if (kind !== null && !kinds.includes(kind)) kinds.push(kind);
  }
  return kinds;
}
// FULFILLMENT (the Advisor's hold on 30b28251c, 13 Dec 01:57Z; a reviewer 01:58Z): `order` covers several ways to get an
// order, and the common kind must never overrule an EXPLICIT conflict between them. A task that names a mode (pickup,
// delivery, catering) is not jumped to a page whose own naming names only other modes. Words and phrases, not sites.
const FULFILLMENT_MODES = Object.freeze({
  collect: ['pickup', 'pickups', 'carryout', 'curbside', 'takeout', 'takeaway', 'pick up', 'carry out', 'take out', 'take away'],
  delivery: ['delivery', 'deliveries', 'deliver', 'delivered'],
  catering: ['catering', 'cater', 'caterer'],
});
// The modes a text names, split into the ones it asks for and the ones it EXCLUDES (a negator up to two words before).
export function fulfillmentModes(text) {
  const wanted = new Set(), excluded = new Set();
  for (const words of clausesOf(text)) for (const [mode, names] of Object.entries(FULFILLMENT_MODES)) {
    for (const name of names) {
      const parts = name.split(' ');
      words.forEach((_, at) => {
        if (parts.every((part, i) => words[at + i] === part)) (negatedAt(words, at) ? excluded : wanted).add(mode);
      });
    }
  }
  return { wanted: new Set([...wanted].filter(mode => !excluded.has(mode))), excluded };
}
// An explicit conflict:
//   - the page names a mode the task EXCLUDES ("pickup, not delivery" never opens a page that names delivery); or
//   - both name a mode and share none.
// A page naming no mode ("Order") is no conflict, nor one naming the task's mode among others ("Pickup or delivery") unless
// the task excluded one of them.
export function fulfillmentConflict(taskText, namingText) {
  const task = fulfillmentModes(taskText);
  const page = fulfillmentModes(namingText), offered = page.wanted;
  if ([...offered].some(mode => task.excluded.has(mode))) return true;
  // ...and the destination's own EXCLUSIONS, read the same way: a page or final named 'Order online, no pickup' (or
  // ?route=order-no-pickup) rules pickup out, so a pickup task never jumps there (a reviewer's CANNOT on 1772c251b).
  if ([...page.excluded].some(mode => task.wanted.has(mode))) return true;
  if (task.wanted.size === 0) return false;
  return offered.size > 0 && ![...offered].some(mode => task.wanted.has(mode));
}
// An address as clauses (a reviewer's CANNOT on a4760c49f; a reviewer 02:29Z): each path segment, and each piece of each
// query value, is its own clause, so negation scope ends where the address separates things. Query separators (& ; between
// parameters; , | + inside a value, raw or percent-encoded) are boundaries: route=no-delivery,pickup-only excludes delivery
// and asks for pickup. The raw query is split before decoding, since a decoder turns '+' into a space.
const addressClauses = address => {
  let parsed;
  try { parsed = new URL(address); } catch { return ''; }
  const decode = piece => { try { return decodeURIComponent(piece); } catch { return piece; } };
  const parts = decode(parsed.pathname).split('/');
  for (const pair of parsed.search.replace(/^\?/u, '').split(/[&;]/u)) {
    const raw = pair.includes('=') ? pair.slice(pair.indexOf('=') + 1) : pair;
    for (const piece of raw.split(/[,|+]|%2C|%7C|%2B|%3B|%26/iu)) parts.push(...decode(piece).split(/[,;|+&]/u));
  }
  return parts.map(part => part.trim()).filter(part => part !== '').join('. ');
};
// The text an entry names itself by: its kept words, its path's words and its subdomain label (never the site's own name).
export function entryNaming(entry, url) {
  let label = '';
  try {
    const { hostname } = new URL(url); const site = siteOfAddress(url);
    // EVERY label below the site (order.catering.firgrove.test reads 'order catering'; a reviewer's CANNOT on
    // 3ee734f15), never the registrable site name.
    const rest = site && hostname.endsWith(`.${site}`) ? hostname.slice(0, -site.length - 1) : '';
    label = rest.split('.').filter(part => part !== '' && !['www', 'm'].includes(part)).join(' ');
  } catch { /* no label */ }
  // Its words, its path and query, and its host labels as SEPARATE clauses: a negator in one never reaches another.
  return `${entry?.words ?? ''}. ${addressClauses(url)}. ${label}`;
}
// What an entry's OWN naming affirms: its kept words, its path's words and its subdomain label (never the site's own name).
export function entryAffirmedKinds(entry, url) {
  return affirmedKindsOfWords(entryNaming(entry, url));
}
// The page a jump would actually OPEN (a recorded final, a locale copy) may not name another thing: if its own path or
// subdomain names any kind, it must affirm the landing's kind; an address that names nothing (/x/42, a root) says nothing.
export function destinationFits(url, kind) {
  // Its path and subdomain label only: the registrable site name (store.test, shop.example) speaks for every page.
  const named = kindsOfWords(entryNaming({}, url));
  return named.length === 0 || entryAffirmedKinds({}, url).includes(kind);
}

// F1 (ROW36C; a reviewer's seam notes, points 1 to 6): what a page IS ranks above where it was found. On a cold map a
// kind-then-source order could not tell the work page (/order, the header's "Order" link) from a dozen same-kind
// marketing pages (/en/about-pizza/order-food-online). A level for each entry, from what the record already keeps: its
// address, its kept words, its region, its kind. No new kept field, and the reply's shape does not change.
// It orders UNPROVEN entries only (a proven entry still leads) and is conditional on the goal's kinds: a `login` path is
// no signal for an order task. Words, not sites.
//   3  the site's own header or main-menu link (region 'nav') whose kept words name one of the goal's kinds
//   2  the path's bare LAST segment IS a name of one of the goal's kinds: one of its words, or one of its PHRASES (Ruling
//      211: a kind is also named by a phrase). /order, /booking, /login; /order-online and /sign-in, separators aside.
//      For RANKING a locale prefix does not change what the page is, so /en/order too. NOT a segment that merely
//      contains a kind word: not /order/build/burrito, not /pizza-menu, not /en/about-pizza/order-food-online.
//      (Landing has its own, stricter rule, F3/F8.)
//   1  a sign-in path segment (login, signin, auth...) anywhere in the path, when the goal names `sign in`
//   0  none of these
const bareWord = text => lexical(text).join('');
const KIND_BARE_WORDS = new Map(Object.entries(KIND_WORDS).map(([kind, words]) => [kind, new Set(words.split(' ').map(bareWord))]));
const pathSegments = address => { try { return decodeURIComponent(new URL(address).pathname).split('/').map(segment => segment.trim()).filter(segment => segment !== ''); } catch { return []; } };
// Whether one path segment IS a name of the kind: exactly one of its words, or exactly one of its phrases.
const segmentNamesKind = (segment, kind) => {
  const words = lexical(segment);
  return KIND_BARE_WORDS.get(kind)?.has(words.join('')) === true || (KIND_PHRASES[kind] ?? []).includes(words.join(' '));
};
export function entrySignal({ url, words = '', region = null }, kinds = []) {
  if (!Array.isArray(kinds) || kinds.length === 0 || typeof url !== 'string') return 0;
  // The site's own menu first, whatever the link's path: the common shape is a header's "Log In" pointing at /login, and
  // that is the site saying where its form is (3), not merely a path that names the kind (2).
  if (region === 'nav' && kinds.includes(kindOfWords(words))) return 3;
  const segments = pathSegments(url);
  if (segments.length > 0 && kinds.some(kind => segmentNamesKind(segments.at(-1), kind))) return 2;
  if (kinds.includes('sign in') && segments.some(segment => segmentNamesKind(segment, 'sign in'))) return 1;
  return 0;
}

// F8 (ROW36C, rule 1): the kind an entry carries OF ITS OWN: one its source stated, or one its own ADDRESS names: a
// subdomain's single label (order., login., accounts.), or a path that is exactly the kind's name with at most a locale
// before it (/order, /en/order, /sign-in). The LANDING rule for a path is stricter than ranking's (F1 takes a bare last
// segment under any prefix), because this can send an agent somewhere. A kind inferred from a link's kept text orders the
// list; it does not qualify a landing: in 36c secure.espn.com landed for "sign in to my account" on a kind inferred from a
// nav link's "Account".
const LOCALE_SEGMENT = /^[a-z]{2}(?:-[a-z]{2})?$/iu;
export function entryOwnKind(entry, url) {
  if (entry?.kind !== undefined) return SITE_MAP_KINDS.includes(entry.kind) ? entry.kind : null;
  if (typeof url !== 'string') return null;
  let hostname = '', segments = [];
  try { ({ hostname } = new URL(url)); segments = pathSegments(url); } catch { return null; }
  const site = siteOfAddress(url);
  const label = site && hostname.endsWith(`.${site}`) ? hostname.slice(0, -site.length - 1) : '';
  if (label !== '' && !label.includes('.') && !['www', 'm'].includes(label)) {
    const byLabel = kindOfWords(label);
    if (byLabel !== null) return byLabel;
  }
  return strictKindPath(url);
}
// ENTRYHINTS kind credit (a reviewer's row 46747e0e, 12 Dec 19:11Z, on the Advisor's 36c note): the route the task
// actually FINISHED on earns its credit even when the map never recorded its kind. In 36c Qatar's agent followed and finished
// on /en-us/manage-booking.html three times, an entry seen only as a page link with no words and no kind; entryOwnKind was
// null, so it earned nothing, while the unfollowed retrievePnr (kind book) would have. For an entry with NO kind of its own
// (never one that states another), the credit's kind is derived for this exact address only:
//   - the goal kinds its own words and path name, when exactly one;
//   - else, when they name no kind at all, the goal's single kind (the task finished here);
//   - anything else (two goal kinds named, or only another kind named) earns nothing.
// It is the CREDIT's kind (offerKind) only. The entry's own kind is not written: entryOwnKind, the landing gate's test
// (F8 rule 1), is unchanged, so this can reorder an offer tie and never qualifies a landing.
function offerCreditKind(entry, url, kinds) {
  if (entry?.kind !== undefined && entry.kind !== null) return null;
  // The entry's words and PATH: the site's own host name speaks for every page (shop.example), and a kind-bearing subdomain
  // label (order., login.) is already its own kind (entryOwnKind).
  const named = kindsOfWords(`${entry?.words ?? ''} ${pathWords(url).join(' ')}`);
  const wanted = named.filter(kind => kinds.includes(kind));
  if (wanted.length === 1) return wanted[0];
  if (named.length === 0 && kinds.length === 1) return kinds[0];
  return null;
}
// F3 (ROW36C; a reviewer's point 1, both lists): the path that is exactly a kind's NAME, a locale at most before it.
// `words` narrows it to a kind's single WORDS: what may corroborate ONE source and so land on it (/order, /order/,
// /en/order; never /order-online, /order/build, /orders/123, /my-orders). A phrase (/order-online, /sign-in) names the
// kind for rule 1, and lands only with a second source.
export function strictKindPath(url, { words = false } = {}) {
  const segments = pathSegments(url);
  if (segments.length !== 1 && !(segments.length === 2 && LOCALE_SEGMENT.test(segments[0]))) return null;
  const name = segments.at(-1);
  if (words) return SITE_MAP_KINDS.find(kind => KIND_BARE_WORDS.get(kind)?.has(bareWord(name)) === true) ?? null;
  return SITE_MAP_KINDS.find(kind => segmentNamesKind(name, kind)) ?? null;
}

// A value that could be a person's or an account's: a mail address, five digits or more (an order, an account, a date
// written as one number), a phone-like group, a uuid's start. Four digits are a calendar year or a small number and are
// kept (ruling 211: /menu-2026, "2026 Holiday Menu"), EXCEPT where they stand as somebody's number: in a path, a
// four-digit segment that is not a year, or any four-digit segment right under orders/, users/, accounts/ and the
// like; in a name, four digits after "#", or four digits that are no year after a word such as order, invoice, account
// or number.
// savedAddress adds token and credential shapes.
const YEAR = /^(?:19|20)\d{2}$/u;
const NUMBERED = /^(?:orders?|users?|accounts?|customers?|invoices?|members?|profiles?|tickets?|bookings?|reservations?|receipts?|payments?|transactions?|id|ids|u|uid)$/iu;
const personal = (text, { path = false } = {}) => {
  if (/@|%40/iu.test(text) || /\d{5,}/u.test(text) || /\d[\s().-]+\d[\d\s().-]{4,}/u.test(text) || /[0-9a-f]{8}-[0-9a-f]{4}/iu.test(text)) return true;
  if (!path) {
    if (/#\s*\d{4}(?!\d)/u.test(text)) return true;
    const numbered = /\b(?:orders?|invoices?|accounts?|tickets?|bookings?|reservations?|confirmation|ref|no|number|id)\b\.?\s*:?\s*(\d{4})(?!\d)/iu.exec(text);
    return numbered !== null && !YEAR.test(numbered[1]);
  }
  const segments = text.split('/');
  return segments.some((segment, at) => /^\d{4}$/u.test(segment) && (!YEAR.test(segment) || NUMBERED.test(segments[at - 1] ?? '')));
};

// Ruling 211: the query names that say which page an address is, on the engines that route by query (OpenCart's
// index.php?route=checkout/cart, ?action=order, ?tab=pricing, a booking vendor's ?restaurant=joes-pizza) or which
// language or store it is for. A value is kept only when it is short, plain, and nothing a person or a session owns.
const QUERY_NAMES = new Set(['route', 'page', 'action', 'view', 'tab', 'mode', 'section', 'controller', 'cmd', 'op', 'lang', 'locale', 'hl',
  'category', 'type', 'service', 'menu', 'ordertype', 'store', 'location', 'restaurant', 'merchant', 'shop', 'brand', 'tenant', 'org', 'flow', 'step',
  'intent', 'product']);
const tokenLike = value => /^[0-9a-f]{12,}$/iu.test(value) || /^ey[A-Za-z0-9_-]{8,}/u.test(value)
  || (value.length >= 16 && /[A-Z]/u.test(value) && /[a-z]/u.test(value) && /\d/u.test(value))
  || (value.length >= 24 && /\d/u.test(value) && !/[/_.,:-]/u.test(value));
const structuralValue = value => /^[A-Za-z0-9/_.,:-]{1,48}$/u.test(value) && !personal(value, { path: true }) && !personal(value) && !tokenLike(value);

// The ONE form of an address the map holds and returns (section 6; row 4). http(s) only; no user name or password,
// no fragment. Of the query, the structural values above are kept, in the order of their names (so one page has one
// address); every other VALUE is dropped and the parameter names are kept beside the address (`parameters`). An
// address whose path holds a token, a credential, a mail address, a long number or any other personal-looking value is
// not an entry page: null, never stored and never returned.
export function entryAddress(url) {
  let parsed;
  try { parsed = new URL(typeof url === 'string' ? url : ''); } catch { return null; }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username !== '' || parsed.password !== '') return null;
  const names = [...new Set([...parsed.searchParams.keys()])].filter(name => /^[A-Za-z][A-Za-z0-9_.-]{0,31}$/u.test(name) && !personal(name));
  const kept = [];
  for (const [name, value] of parsed.searchParams) {
    if (kept.length < SITE_MAP_V1.query && QUERY_NAMES.has(name.toLowerCase()) && names.includes(name) && !kept.some(([held]) => held === name) && structuralValue(value)) kept.push([name, value]);
  }
  kept.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  parsed.search = ''; parsed.hash = '';
  const saved = savedAddress(parsed.href);
  if (saved.lossy || saved.address === '') return null;
  let path = '';
  try { path = decodeURIComponent(parsed.pathname); } catch { return null; }
  const address = `${saved.address}${kept.length ? `?${kept.map(([name, value]) => `${name}=${value}`).join('&')}` : ''}`;
  if (personal(path, { path: true }) || address.length > 512) return null;
  return { url: address, site: siteOfAddress(saved.address), origin: parsed.origin,
    ...(names.length ? { parameters: names.sort().slice(0, SITE_MAP_V1.parameters) } : {}) };
}

// A site's published search address (section 4.4; the source of part 2): one `{words}` where the query goes, in a
// query value or a path segment; everything else held to the address rule above.
export function searchPattern(pattern) {
  if (typeof pattern !== 'string' || pattern.split('{words}').length !== 2 || pattern.length > 512) return null;
  let parsed;
  try { parsed = new URL(pattern.replace('{words}', 'apcwords')); } catch { return null; }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username !== '' || parsed.password !== '' || parsed.hash !== '') return null;
  const slots = [...parsed.searchParams].filter(([, value]) => value === 'apcwords');
  const inPath = parsed.pathname.split('/').includes('apcwords');
  if (slots.length + Number(inPath) !== 1 || [...parsed.searchParams].some(([name, value]) => value !== 'apcwords' && (personal(value) || personal(name) || value.length > 40))) return null;
  const bare = new URL(parsed.href); bare.search = '';
  if (savedAddress(bare.href.replace('apcwords', 'words')).lossy) return null;
  return { search: pattern, site: siteOfAddress(parsed.href), origin: parsed.origin };
}

// The words that name an entry, as kept: one line, at most 120 characters; a name that holds a personal-looking value
// ("Hi, pat@example.com") is not kept at all, the address stays.
export function entryWords(words) {
  const text = typeof words === 'string' ? words.normalize('NFKC').replace(/[\u0000-\u001f\u007f\s]+/gu, ' ').trim() : '';
  return text === '' || personal(text) ? '' : [...text].slice(0, SITE_MAP_V1.words).join('');
}

// QATAR R1 (a reviewer's final ruling, 12 Dec 02:14Z): words that name nothing a person would go to. A page's skip link
// ('Skip to content', its href the page's own #main) or a menu toggle labels the page's own address with chrome, and the
// page outranks the site's own files, so on Qatar's retrieve page 'Skip to content' replaced 'Manage booking'. Boilerplate
// is a known skip/navigation phrase, or text with no content word at all; it never becomes, or replaces, an entry's words.
const BOILERPLATE_WORDS = new Set(['skip', 'to', 'the', 'a', 'an', 'main', 'content', 'contents', 'navigation', 'nav', 'menu',
  'toggle', 'open', 'close', 'back', 'top', 'go', 'jump', 'link', 'links', 'section', 'page', 'site', 'of', 'and', 'or', 'more', 'here']);
const CONTENT_WORD = /\p{L}{2,}|\p{N}+/gu;
export function boilerplateWords(words) {
  const text = typeof words === 'string' ? words.normalize('NFKC').toLowerCase() : '';
  const tokens = text.match(CONTENT_WORD) ?? [];
  return tokens.length === 0 || tokens.every(token => BOILERPLATE_WORDS.has(token));
}

// A source's own name: what its freshness is kept under.
const SOURCE_NAME = /^[a-z][a-z0-9-]{0,39}$/u;
export const emptySiteMap = site => ({ schema: SITE_MAP_V1.schema, site, origins: [], entries: {}, searches: {}, read: {} });

export const SITE_MAP_PROVENANCE = Object.freeze(['public', 'authenticated']);
const PUBLIC_EXPORT_SOURCES = Object.freeze(['page', 'site', 'app', 'probe', 'index']);

export function siteMapValid(record, site = record?.site) {
  return record !== null && typeof record === 'object' && record.schema === SITE_MAP_V1.schema && typeof record.site === 'string'
    && record.site === site && Array.isArray(record.origins) && record.origins.every(origin => typeof origin === 'string')
    && (record.publicOrigins === undefined || (Array.isArray(record.publicOrigins) && record.publicOrigins.every(origin => typeof origin === 'string')))
    && [record.entries, record.searches, record.read].every(part => part !== null && typeof part === 'object' && !Array.isArray(part))
    && Object.entries(record.entries).every(([url, entry]) => entryAddress(url)?.url === url && entry !== null && typeof entry === 'object'
      && typeof entry.words === 'string' && Array.isArray(entry.from) && entry.from.every(from => SITE_MAP_V1.sources.includes(from))
      && (entry.provenance === undefined || SITE_MAP_PROVENANCE.includes(entry.provenance))
      && (entry.publicSources === undefined || (Array.isArray(entry.publicSources) && entry.publicSources.every(from => PUBLIC_EXPORT_SOURCES.includes(from))))
      && (entry.publicWords === undefined || typeof entry.publicWords === 'string')
      && (entry.publicFinal === undefined || entryAddress(entry.publicFinal)?.url === entry.publicFinal)
      && (entry.publicConfirmations === undefined || (Number.isSafeInteger(entry.publicConfirmations) && entry.publicConfirmations >= 0))
      && [entry.firstAt, entry.lastAt, entry.confirmations, entry.misses].every(Number.isSafeInteger))
    && Object.entries(record.searches).every(([pattern, meta]) => searchPattern(pattern) !== null
      && meta !== null && typeof meta === 'object' && (meta.provenance === undefined || SITE_MAP_PROVENANCE.includes(meta.provenance)));
}

const count = value => (Number.isSafeInteger(value) && value > 0 ? value : 0);
// Whether an entry leads ('proven'), is listed in its turn ('seen'), or has stopped working ('demoted'); `landable`
// is the learners' full gate, for a direct landing.
export function entryStanding(entry, gate = SITE_MAP_V1.gate) {
  const confirmations = count(entry?.confirmations), misses = count(entry?.misses);
  const rate = confirmations + misses === 0 ? 1 : confirmations / (confirmations + misses);
  const demoted = misses >= gate.misses && rate < gate.rate;
  return { standing: demoted ? 'demoted' : confirmations > 0 ? 'proven' : 'seen', confirmations, misses,
    landable: !demoted && confirmations >= gate.confirmations && rate >= gate.rate };
}
// ROW36C, the `confirmed` tier, a standing of its own (entryStanding's shape is Part 1's and stays as it was): a
// corroborated landing the agent ACTED on, counted apart from the learned confirmations so a rerun reports the tiers
// separately, for the goal kind it was landed for (landKind). The same gate, on its own count; an abandoned landing (a
// `left` or a `miss`) counts against it like a dead address.
// QATAR R3: a followed offer the task finished on (offerConfirmations, an integer count): its weight in the tie-break.
export const OFFER_CONFIRMATION_WEIGHT = 0.5;
export function landingStanding(entry, gate = SITE_MAP_V1.gate) {
  // a reviewer's CANNOT on af856283e: a followed offer's credit is no landing and never grants this tier (it breaks a
  // Tier 2 tie in rankSiteMap, nothing more).
  const landKind = entry?.landKind ?? null;
  const landings = count(entry?.landConfirmations), misses = count(entry?.misses);
  const rate = landings + misses === 0 ? 1 : landings / (landings + misses);
  return { confirmed: landings >= gate.confirmations && rate >= gate.rate, landConfirmations: landings, landKind };
}

// One fold for everything that changes a map. `changes` are, in order:
//   { at, from, url, words?, kind?, region?, final?, authRequired? }   a source saw this address (`final`: where it
//                                                       redirected to; `authRequired`: seen only when signed in)
//   { at, from, search }                                a source saw this search pattern
//   { at, confirm: url, kind?, words? }                 a task of this installation did its work from this address
//   { at, miss: url }                                   a hinted address failed, bounced or was abandoned
//   { at, left: url }                                   a DIRECT landing the agent left without acting on it (ROW36C)
//   { at, confirmLanding: url, kind }                   the agent acted on a corroborated landing: the `confirmed` tier
//   { at, confirmOffer: url, kinds }                    a task followed this offered address and finished on it (QATAR
//                                                       R3): half a landing, for the entry's own kind if `kinds` has it
//   { at, read: name }                                  the source of this NAME finished reading this site (freshness,
//                                                       never date each other)
//   { at, origin }                                      the engine stood on this origin of the site
// A change that breaks a rule is dropped, never repaired. Returns the same record when nothing changed.
export function foldSiteMap(record, changes, { limit = SITE_MAP_V1.addresses } = {}) {
  const map = {
    ...record,
    origins: [...record.origins],
    ...(Array.isArray(record.publicOrigins) ? { publicOrigins: [...record.publicOrigins] } : {}),
    entries: { ...record.entries },
    searches: { ...record.searches },
    read: { ...record.read },
  };
  let changed = false;
  const entryAt = (url, at) => {
    const address = entryAddress(url);
    if (address === null) return null;
    const held = map.entries[address.url];
    if (held) return { address, entry: { ...held, from: [...held.from], ...(Array.isArray(held.publicSources) ? { publicSources: [...held.publicSources] } : {}) } };
    return { address, entry: { words: '', from: [], firstAt: at, lastAt: at, confirmations: 0, misses: 0,
      ...(address.parameters ? { parameters: address.parameters } : {}) } };
  };
  for (const change of Array.isArray(changes) ? changes : []) {
    const at = change?.at;
    if (!Number.isSafeInteger(at) || at < 0) continue;
    const isPublic = change.provenance === 'public';
    if (typeof change.origin === 'string') {
      if (siteOfAddress(change.origin) === map.site) {
        try {
          if (new URL(change.origin).origin === change.origin) {
            if (!map.origins.includes(change.origin) && map.origins.length < SITE_MAP_V1.subdomains) {
              map.origins.push(change.origin);
              changed = true;
            }
            if (isPublic) {
              const pub = map.publicOrigins ?? [];
              if (!pub.includes(change.origin) && pub.length < SITE_MAP_V1.subdomains) {
                map.publicOrigins = [...pub, change.origin];
                changed = true;
              }
            }
          }
        } catch { /* not an origin */ }
      }
      continue;
    }
    // A backoff's not-before time (ROW36C; the Verifier on f28c36a86, 24): written whenever it is LATER than the one held,
    // never shortened, and apart from the read stamps' coalescing, so a renewal in the same step still persists.
    if (typeof change.backoff === 'string' && Number.isSafeInteger(change.until)) {
      if (SOURCE_NAME.test(change.backoff) && (Object.hasOwn(map.read, change.backoff) || Object.keys(map.read).length < SITE_MAP_V1.readKeys)
        && (map.read[change.backoff] === undefined || change.until > map.read[change.backoff])) { map.read[change.backoff] = change.until; changed = true; }
      continue;
    }
    if (typeof change.read === 'string') {
      if (SOURCE_NAME.test(change.read) && (Object.hasOwn(map.read, change.read) || Object.keys(map.read).length < SITE_MAP_V1.readKeys)
        && !(at - map.read[change.read] < SITE_MAP_V1.seenStepMs)) { map.read[change.read] = at; changed = true; }
      continue;
    }
    if (typeof change.search === 'string') {
      const pattern = searchPattern(change.search);
      if (pattern === null || !SITE_MAP_V1.sources.includes(change.from)) continue;
      const held = map.searches[pattern.search];
      if (!held && Object.keys(map.searches).length >= SITE_MAP_V1.searches) continue;
      const nextProv = isPublic ? 'public' : (held?.provenance ?? (change.provenance === 'authenticated' ? 'authenticated' : undefined));
      if (held && held.from.includes(change.from) && held.provenance === nextProv && at - held.lastAt < SITE_MAP_V1.seenStepMs) continue;
      map.searches[pattern.search] = {
        from: [...new Set([...(held?.from ?? []), change.from])],
        firstAt: held?.firstAt ?? at,
        lastAt: Math.max(held?.lastAt ?? 0, at),
        ...(nextProv !== undefined ? { provenance: nextProv } : {}),
      };
      changed = true;
      continue;
    }
    if (typeof change.miss === 'string') {
      const found = entryAt(change.miss, at);
      if (found === null || !map.entries[found.address.url]) continue;
      map.entries[found.address.url] = { ...found.entry, misses: count(found.entry.misses) + 1, missAt: at };
      changed = true;
      continue;
    }
    // ROW36C (a reviewer's three conditions): a DIRECT landing the agent left without acting on it. It counts toward
    // the same demotion a dead address does (rows 5 and 6), and is told apart from one.
    if (typeof change.left === 'string') {
      const found = entryAt(change.left, at);
      if (found === null || !map.entries[found.address.url]) continue;
      map.entries[found.address.url] = { ...found.entry, misses: count(found.entry.misses) + 1, leftAt: at };
      changed = true;
      continue;
    }
    // ROW36C, the `confirmed` tier (Leader approved 21:48Z): a corroborated landing the agent ACTED on, counted apart from
    // the learned `confirmations` so the rerun reports the tiers separately, for the goal kind it was landed for. An
    // own-proven entry needs no second tier. An abandoned landing still demotes it (the `left` and `miss` rows above).
    // QATAR R3: a FOLLOWED offer the task finished on: its own integer count (offerConfirmations), each weighing half a
    // landing in landingStanding and half a confirmation in the ranking, for the goal kind it was earned for.
    if (typeof change.confirmOffer === 'string') {
      const kinds = Array.isArray(change.kinds) ? change.kinds.filter(kind => SITE_MAP_KINDS.includes(kind)) : [];
      const found = kinds.length > 0 ? entryAt(change.confirmOffer, at) : null;
      if (found === null || !map.entries[found.address.url]) continue;
      const held = map.entries[found.address.url];
      if (entryStanding(held).landable) continue;      // own-proven: it needs no second tier
      // Credited ONLY to this entry, for ITS OWN kind, when the task wanted that kind; kept under offerKind, never written
      // over landKind (the kind its landings were confirmed for).
      // An entry whose own kind has CHANGED since its earlier credits (a reviewer's rework CANNOT): those credits were
      // for what the page was; the count starts again for what it is.
      const ownKind = entryOwnKind(held, found.address.url);
      const own = ownKind ?? offerCreditKind(held, found.address.url, kinds);
      if (own === null || !kinds.includes(own)) continue;
      // a reviewer's CANNOTs on 9551703ad and a0a145693: a credit earned with a DERIVED kind is counted apart
      // (offerDerived) from one earned for the entry's own kind (offerConfirmations), and stays derived when the entry later
      // gets a kind of its own. Both restart when the credited kind changes.
      const same = held.offerKind === own;
      const keptOwn = same ? count(held.offerConfirmations) : 0, keptDerived = same ? count(held.offerDerived) : 0;
      const { offerConfirmations: _own, offerDerived: _derived, ...rest } = held;
      map.entries[found.address.url] = { ...rest, offerKind: own, offerConfirmAt: at,
        ...(ownKind !== null || keptOwn > 0 ? { offerConfirmations: keptOwn + (ownKind !== null ? 1 : 0) } : {}),
        ...(ownKind === null || keptDerived > 0 ? { offerDerived: keptDerived + (ownKind === null ? 1 : 0) } : {}) };
      changed = true;
      continue;
    }
    if (typeof change.confirmLanding === 'string') {
      const found = SITE_MAP_KINDS.includes(change.kind) ? entryAt(change.confirmLanding, at) : null;
      if (found === null || !map.entries[found.address.url]) continue;
      const held = map.entries[found.address.url];
      if (entryStanding(held).landable) continue;      // own-proven (two learned confirmations at the gate's rate): it needs no second tier. One learned confirmation is not that.
      map.entries[found.address.url] = { ...held, landConfirmations: count(held.landConfirmations) + 1, landKind: change.kind, landConfirmAt: at };
      changed = true;
      continue;
    }
    const confirm = typeof change.confirm === 'string';
    const from = confirm ? 'learned' : change.from;
    const found = SITE_MAP_V1.sources.includes(from) && typeof (confirm ? change.confirm : change.url) === 'string'
      ? entryAt(confirm ? change.confirm : change.url, at) : null;
    if (found === null) continue;
    const { address, entry } = found;
    // QATAR R1: boilerplate is no name; the entry keeps the words it has, and the source that gave them (wordsFrom).
    const offered = entryWords(change.words), words = boilerplateWords(offered) ? '' : offered;
    const kind = SITE_MAP_KINDS.includes(change.kind) ? change.kind : null;
    // A name the page itself shows outranks one a file or an index gives; among equals the first kept name stays.
    const rank = SITE_MAP_V1.sources.indexOf(from), heldRank = entry.wordsFrom === undefined ? Infinity : SITE_MAP_V1.sources.indexOf(entry.wordsFrom);
    if (words !== '' && (entry.words === '' || (from === 'page' && heldRank !== SITE_MAP_V1.sources.indexOf('page')))) { entry.words = words; entry.wordsFrom = from; }
    else if (words !== '' && rank < heldRank && from !== 'learned') { entry.words = words; entry.wordsFrom = from; }
    if (kind !== null && (entry.kind === undefined || confirm)) entry.kind = kind;
    if (!entry.from.includes(from)) entry.from = SITE_MAP_V1.sources.filter(source => source === from || entry.from.includes(source));
    if (['nav', 'main', 'page'].includes(change.region) && entry.region !== 'nav') entry.region = change.region;
    if (typeof change.final === 'string') { const final = entryAddress(change.final); if (final !== null && final.url !== address.url) entry.final = final.url; }
    // QATAR R2: the <link rel=canonical> a copy the browser opened declares, when it names another copy of the same page
    // (kept apart from `final`: landing goes to final, and a copy is not sent to another language's address).
    if (typeof change.canonical === 'string') {
      const canonical = entryAddress(change.canonical);
      if (canonical !== null && canonical.url !== address.url && localeCopyOf(canonical.url)?.key === localeCopyOf(address.url)?.key) entry.canonical = canonical.url;
    }
    if (change.authRequired === true) {
      entry.authRequired = true;
      // An authRequired page is NEVER eligible for public export: clear any prior public provenance fields.
      delete entry.provenance; delete entry.publicSources; delete entry.publicWords; delete entry.publicFinal; delete entry.publicConfirmations;
    } else if (isPublic && !confirm && PUBLIC_EXPORT_SOURCES.includes(from)) {
      entry.provenance = 'public';
      const heldPub = entry.publicSources ?? [];
      if (!heldPub.includes(from)) entry.publicSources = PUBLIC_EXPORT_SOURCES.filter(s => s === from || heldPub.includes(s));
      if (words !== '' && entry.publicWords === undefined) entry.publicWords = words;
      else if (words !== '' && from === 'page') entry.publicWords = words;
      if (typeof change.final === 'string') {
        const pubFinal = entryAddress(change.final);
        if (pubFinal !== null && pubFinal.url !== address.url) entry.publicFinal = pubFinal.url;
      }
    } else if (change.provenance === 'authenticated' && entry.provenance === undefined) {
      entry.provenance = 'authenticated';
    }
    if (confirm) {
      entry.confirmations = count(entry.confirmations) + 1;
      entry.confirmAt = at;
      if (isPublic && entry.authRequired !== true) entry.publicConfirmations = count(entry.publicConfirmations) + 1;
    }
    if (confirm || at - entry.lastAt >= SITE_MAP_V1.seenStepMs) entry.lastAt = Math.max(entry.lastAt, at);
    const before = map.entries[address.url];
    if (before !== undefined && JSON.stringify(before) === JSON.stringify(entry)) continue;
    map.entries[address.url] = entry;
    changed = true;
  }
  if (!changed) return record;
  const urls = Object.keys(map.entries);
  if (urls.length > limit) {
    // Least recently useful first out: an entry this installation proved stays before one it only saw.
    const keep = urls.map(url => ({ url, entry: map.entries[url] }))
      .sort((a, b) => Number(count(b.entry.confirmations) > 0) - Number(count(a.entry.confirmations) > 0) || b.entry.lastAt - a.entry.lastAt || (a.url < b.url ? -1 : 1))
      .slice(0, limit);
    map.entries = Object.fromEntries(keep.map(row => [row.url, row.entry]));
  }
  return map;
}

// Section 6, freshness: the sources whose last full read of this site is older than their term (or never happened).
export function staleSources(record, now, terms = SITE_MAP_V1.refreshMs) {
  return Object.keys(terms).filter(source => !(Number.isSafeInteger(record?.read?.[source]) && now - record.read[source] < terms[source]));
}

// Section 5.7. Order: proven first (more net confirmations first), then a kind the task names, then shared words
// (the task's words against the entry's name, its path and its subdomain), then the source's place, then the address.
// A demoted entry, and any address in `without` (one that has just failed, row 5), is left out. Each returned entry is
// what a reply carries: { url, words?, kind?, from, proven?, authRequired? }, then the site's search patterns as
// { search, from }.
// Ruling 211 (row 11), the hybrid: with `scores` (address -> how close the bundled embedding model finds the entry's
// name to the task, 0 to 1; src/apc-site-map.mjs asks it for the candidates `siteMapRerankLabels` names), an entry the
// model finds close is a hint even with no shared word, and closeness orders entries together with kind and words.
// Without `scores` (the model off, cold or late) the order is the lexical one, unchanged.
const SEMANTIC_FLOOR = 0.35;
function candidateRows(record, { task = '', without = [], here = null, landing = false } = {}) {
  const words = new Set(taskLinkWords(task)), kinds = kindsOfWords(task);
  const skip = new Set([...without, here].map(url => entryAddress(url ?? '')?.url).filter(Boolean));
  const rows = [];
  for (const [url, entry] of Object.entries(record?.entries ?? {})) {
    if (skip.has(url) || (entry.final !== undefined && skip.has(entry.final))) continue;
    const standing = entryStanding(entry);
    if (standing.standing === 'demoted') continue;
    const named = [...lexical(entry.words), ...pathWords(url), ...hostWords(url)];
    const kind = entry.kind ?? kindsOfWords(`${entry.words} ${pathWords(url).join(' ')} ${hostWords(url).join(' ')}`)[0] ?? null;
    const kindAt = kind === null ? -1 : kinds.indexOf(kind);
    const shared = named.length === 0 ? 0 : new Set(named.filter(word => words.has(word))).size;
    // F1: an entry whose own kind is not one of the goal's gets no signal, whatever its path or link text say.
    const signal = entrySignal({ url, words: entry.words, region: entry.region }, kind !== null && kindAt < 0 ? [] : kinds);
    // QATAR R3: followed-and-confirmed offers, each half a confirmation, for the kind they were earned for (offerKind).
    // A DERIVED credit (offerDerived: earned for an entry with no kind of its own) orders the OFFERS only. The landing
    // planner's view (`landing`) leaves it out entirely, so every automatic choice is what it would be without it (Code
    // worker 2's CANNOTs on 9551703ad and a0a145693).
    const credits = count(entry.offerConfirmations) + (landing ? 0 : count(entry.offerDerived));
    const earned = standing.standing !== 'demoted' && kinds.includes(entry.offerKind) ? credits * OFFER_CONFIRMATION_WEIGHT : 0;
    // a reviewer's CANNOT on af856283e: the credit is a TIE-BREAK only (a reviewer: "BREAKS a Tier 2 TIE in its favour
    // (not a path to Tier 1)"). It never makes an entry proven; it orders rows that are equal on every evidence key.
    const proven = standing.standing === 'proven' ? standing.confirmations - standing.misses : 0;
    rows.push({ url, entry, kind, named, proven, earned,
      kindRank: kindAt < 0 ? Infinity : kindAt, shared, signal, source: Math.min(...entry.from.map(from => SITE_MAP_V1.sources.indexOf(from))) });
  }
  return { rows, asked: words.size > 0 || kinds.length > 0 };
}
// Section 5.7, then F1: the signal sits after the kind and BEFORE the shared words (dominos' SEO pages share "pizza" with
// the goal; the work page is still the one that IS an order page).
const lexicalOrder = (a, b) => a.kindRank - b.kindRank || b.signal - a.signal || b.shared - a.shared || a.source - b.source
  || (b.earned ?? 0) - (a.earned ?? 0)   // QATAR R3: equal on the evidence keys the landing gate reads, a followed offer leads
  || Number(b.entry.region === 'nav') - Number(a.entry.region === 'nav') || a.url.length - b.url.length || (a.url < b.url ? -1 : 1);
const provenOrder = (a, b) => Number(b.proven > 0) - Number(a.proven > 0)
  || (a.proven > 0 && b.proven > 0 ? Number(b.kindRank !== Infinity || b.shared > 0) - Number(a.kindRank !== Infinity || a.shared > 0) || b.proven - a.proven : 0);

// F1 (the Advisor's fold): same-kind siblings under one directory. When MORE than three offered candidates share a kind AND
// a parent directory (/en/about-pizza/*), the two that rank highest for the task are kept and the rest of that directory
// go: dominos' twelve SEO pages stop filling the list, and cannot hide a real entry (the two best remain). Three or fewer
// in a directory: left alone. The site's ROOT is not a directory (/order, /orders, /order-status and /order-online share
// it and must not fold against one another): a real parent has at least one segment. The candidates are COUNTED, a
// proven one included (it is one of the two that rank highest, proven leading); and a proven entry is never folded, so
// three proven siblings under one directory are all kept.
// Arrival offers only: rankSiteMap's `fold`, which the siteMap op and the inventory never pass.
const parentDirectory = url => {
  try {
    const { pathname } = new URL(url);
    const cut = pathname.replace(/\/+$/u, '').lastIndexOf('/');
    return cut <= 0 ? null : pathname.slice(0, cut);
  } catch { return null; }
};
export function foldSiblingDirectories(rows) {
  const groups = new Map();
  rows.forEach((row, at) => {
    if (row.kind === null) return;
    const parent = parentDirectory(row.url);
    if (parent === null) return;
    const key = `${row.kind}\u0000${parent}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(at);
  });
  const dropped = new Set();
  for (const ats of groups.values()) {
    if (ats.length <= 3) continue;
    let kept = 0;
    for (const at of ats) {                      // in ranked order: a proven one leads and takes one of the two places
      kept += 1;
      if (kept > 2 && rows[at].proven <= 0) dropped.add(at);   // ...and is never folded, wherever three proven siblings stand
    }
  }
  return dropped.size === 0 ? rows : rows.filter((_, at) => !dropped.has(at));
}

// The candidates the embedding model is asked about: the first `rerank` in lexical order, each with the text that names
// it (its kept name, its path's and its subdomain's words). Nothing personal is in a label: all of it is the map's own.
export function siteMapRerankLabels(record, { task = '', without = [], here = null } = {}) {
  const { rows } = candidateRows(record, { task, without, here });
  return rows.sort((a, b) => provenOrder(a, b) || lexicalOrder(a, b)).slice(0, SITE_MAP_V1.rerank)
    .map(row => ({ url: row.url, label: [row.entry.words, ...new Set([...pathWords(row.url), ...hostWords(row.url)])].filter(Boolean).join(' ') }));
}

// The candidates of a task on a site, scored and in the order of section 5.7, F1 and ruling 211: the ONE order every
// caller ranks by (the reply, the rerank's candidates, and F8's landing gate, which asks who strictly leads a kind).
function scoredRows(record, { task, without, here, scores, landing = false }) {
  const { rows, asked } = candidateRows(record, { task, without, here, landing });
  const close = row => { const value = scores === null ? NaN : scores instanceof Map ? scores.get(row.url) : scores[row.url]; return Number.isFinite(value) ? Math.max(0, Math.min(1, value)) : 0; };
  for (const row of rows) { row.close = close(row); row.hybrid = Math.round((Number(row.kindRank !== Infinity) * 0.25 + Math.min(row.shared, 3) * 0.25 + row.close) * 1000); }
  // With a task, an entry that neither is proven nor shares a kind or a word with it (nor reads close to it) is not a hint for that task.
  const relevant = !asked && scores === null ? rows : rows.filter(row => row.proven > 0 || row.kindRank !== Infinity || row.shared > 0 || row.close >= SEMANTIC_FLOOR);
  relevant.sort((a, b) => provenOrder(a, b) || b.signal - a.signal || (scores === null ? 0 : b.hybrid - a.hybrid) || lexicalOrder(a, b));
  return relevant;
}

export function rankSiteMap(record, { task = '', limit = SITE_MAP_V1.arrival, without = [], here = null, scores = null, fold = false, landing = false } = {}) {
  const relevant = scoredRows(record, { task, without, here, scores, landing });
  // F1 (the Advisor's fold), an arrival offer only: see foldSiblingDirectories.
  const kept = fold ? foldSiblingDirectories(relevant) : relevant;
  const cap = Number.isSafeInteger(limit) && limit > 0 ? Math.min(limit, SITE_MAP_V1.request) : SITE_MAP_V1.arrival;
  const searches = Object.entries(record?.searches ?? {}).map(([search, held]) => ({ search, from: held.from[0] }));
  const entries = kept.slice(0, Math.max(0, cap - Math.min(searches.length, 1))).map(row => ({ url: row.entry.final ?? row.url,
    ...(row.entry.words !== '' ? { words: row.entry.words } : {}), ...(row.kind !== null ? { kind: row.kind } : {}),
    from: row.entry.from[0], ...(row.proven > 0 && count(row.entry.confirmations) > 0 ? { proven: count(row.entry.confirmations) } : {}),
    ...(row.entry.authRequired === true ? { authRequired: true } : {}) }));
  return [...entries, ...searches.slice(0, 1)];
}

// QATAR R2 (a reviewer's final ruling, 12 Dec 02:14Z), NARROW: copies of the SAME page on the SAME host in other
// languages are one candidate. A copy is an address whose path is identical to another's once a leading /<lang>/ segment
// (two letters, or lang-region: /ar/, /en-us/) or a dotted locale suffix (/manage-booking.en.html) is removed; the
// language must be one Intl knows (so /go/ or /us/ is no locale). Nothing else is merged. On Qatar a /ar/ copy of the
// manage-booking page tied with the English one, and a tie OFFERS.
const LOCALE_SHAPE = /^([a-z]{2})(?:[-_]([a-z]{2}))?$/iu;
const WORD_NOT_LOCALE = new Set(['my', 'to', 'so', 'is', 'am', 'be', 'as', 'or', 'an', 'id', 'hi', 'ie']);
const LANGUAGE_NAMES = (() => { try { return new Intl.DisplayNames(['en'], { type: 'language', fallback: 'none' }); } catch { return null; } })();
export function localeOfSegment(segment) {
  const shape = typeof segment === 'string' ? LOCALE_SHAPE.exec(segment) : null;
  if (shape === null) return null;
  const language = shape[1].toLowerCase();
  // A bare segment that is also an everyday word (/my/trips, /to/, /id/) is a path, not a language: not merging only means
  // offering, merging two different pages would land on the wrong one.
  if (!shape[2] && WORD_NOT_LOCALE.has(language)) return null;
  try { if (LANGUAGE_NAMES !== null && LANGUAGE_NAMES.of(language) === undefined) return null; } catch { return null; }
  return shape[2] ? `${language}-${shape[2].toLowerCase()}` : language;
}
// { key, locale } for an address: `key` names the page whatever its language (host + path without the locale + query);
// `locale` is the copy's own (null: the copy with no locale in its address).
export function localeCopyOf(address) {
  let parsed;
  try { parsed = new URL(address); } catch { return null; }
  const segments = parsed.pathname.split('/');            // ['', 'en-us', 'manage-booking'] (a trailing '' keeps a trailing slash)
  let locale = null;
  if (segments.length > 2 && localeOfSegment(segments[1]) !== null && segments.slice(2).some(segment => segment !== '')) {
    locale = localeOfSegment(segments[1]); segments.splice(1, 1);
  } else {
    const last = segments.at(-1), suffix = /^(.+)\.([a-z]{2}(?:[-_][a-z]{2})?)(\.html?)?$/iu.exec(last ?? '');
    if (suffix !== null && localeOfSegment(suffix[2]) !== null) { locale = localeOfSegment(suffix[2]); segments[segments.length - 1] = suffix[1] + (suffix[3] ?? ''); }
  }
  return { key: `${parsed.host.toLowerCase()}${segments.join('/')}${parsed.search}`, locale };
}
const sameLanguage = (a, b) => typeof a === 'string' && typeof b === 'string' && a.split('-')[0] === b.split('-')[0];
// The session's locale, from the address the home page was asked at (/en-us/ -> en-us); null when that address names none.
export function sessionLocaleOf(homeAddress) {
  try { return localeOfSegment(new URL(homeAddress).pathname.split('/')[1] ?? ''); } catch { return null; }
}
// The copy of a page to land on: the session's locale (exact, else the one copy in its language); else the page's
// canonical copy, as the SITE stated it (the map keeps no <link rel=canonical> per entry, so: the copy another copy's
// address redirected to, its `final`; a copy that merely has no locale in its address is NOT taken for the canonical:
// that would be a guess); else null, and the task is OFFERED. A locale is never guessed. `copies`: [{ url, locale }] of
// one page; `canonical`: the stated canonical's address, or null.
export function chooseLocaleCopy(copies, sessionLocale, canonical = null) {
  if (!Array.isArray(copies) || copies.length === 0) return null;
  if (sessionLocale) {
    const exact = copies.find(copy => copy.locale === sessionLocale);
    if (exact) return exact;
    const language = copies.filter(copy => sameLanguage(copy.locale, sessionLocale));
    if (language.length === 1) return language[0];
  }
  return canonical === null ? null : copies.find(copy => copy.url === canonical) ?? null;
}

// F8 (ROW36C, rule 2): for the landing gate. Whether the entry `url` (a key of the record) is STRICTLY ahead of every other
// candidate of its kind, on the ranking. Equal on the keys that say what a page is and how it reads: a proven entry, the
// F1 signal, the kind, the shared words, the source. The address tie-breaks (a shorter address, the alphabet) are no
// reason to send an agent somewhere, and neither is the model's closeness: a difference between two embedding scores on
// pages that are otherwise the same page is noise, and it cannot make a landing. A tie means OFFER, not land.
export function siteMapLeadsItsKind(record, { task = '', url, here = null, without = [], scores = null, landing = false } = {}) {
  if (typeof url !== 'string') return { leads: false, kind: null, rivals: 0 };
  const rows = scoredRows(record, { task, without, here, scores, landing });
  const at = rows.findIndex(row => row.url === url);
  if (at < 0 || rows[at].kind === null) return { leads: false, kind: rows[at]?.kind ?? null, rivals: 0 };
  const kind = rows[at].kind;
  // QATAR R3: the followed-offer credit is the last key: it decides between rows equal on everything above, nothing more.
  const key = row => `${row.proven > 0 ? 1 : 0}|${row.signal}|${row.shared}|${row.source}|${row.earned ?? 0}`;
  // Every other entry of the kind is a rival, eligible or not (seam review 812fd1fc0: a stronger same-kind entry that the
  // gate itself will skip, an authRequired one, is still the better page; the landing is not passed down to a weaker one).
  // The rows are in the ranking's order, which is the evidence order: "strictly ahead of every rival" is "first of its
  // kind here", and a rival with the same evidence is a tie however the address tie-breaks ordered the two.
  // QATAR R2: the page's copies in other languages are the same candidate, not its rivals (grouped BEFORE the tie is
  // judged; siteMapLocaleCopies lists them for the landing to choose among).
  const page = localeCopyOf(url)?.key ?? null;
  const copyOf = (row, i) => i === at || (page !== null && localeCopyOf(row.url)?.key === page);
  // Affirmative fit (13 Dec), landing view only: a same-kind row whose own naming does not affirm the kind (a 'Deals' menu
  // link for an order goal) is a related page, not a better place for the action: it is neither the leader nor a rival of
  // a jump. A rival that does affirm the kind still counts, eligible or not (seam review 812fd1fc0's rule stands).
  // ...and, likewise, a row whose own naming names only OTHER fulfillment modes than the task's (a Delivery page for a pickup
  // task) is not a place for this action.
  const affirms = row => !landing || (entryAffirmedKinds(row.entry, row.url).includes(kind) && !fulfillmentConflict(task, entryNaming(row.entry, row.url)));
  const ofKind = rows.map((row, i) => ({ row, i })).filter(({ row }) => row.kind === kind && affirms(row));
  const rivals = ofKind.filter(({ row, i }) => !copyOf(row, i)).map(({ row }) => row);
  // The rows are in the ranking's order: the page leads when its best copy is the first of its kind, and no rival has
  // that copy's evidence.
  const best = ofKind[0];
  const firstOfItsKind = best !== undefined && copyOf(best.row, best.i);
  return { leads: firstOfItsKind && rivals.every(row => key(row) !== key(best.row)), kind, rivals: rivals.length };
}
// QATAR R2: the entry `url`'s copies in other languages that the map holds (the entry included), each { url, locale },
// and the canonical copy the site stated (another copy's redirect to it, or its declared rel=canonical), or null.
export function siteMapLocaleCopies(record, url) {
  const page = typeof url === 'string' ? localeCopyOf(url)?.key ?? null : null;
  if (page === null) return { copies: [], canonical: null };
  const copies = Object.keys(record?.entries ?? {}).filter(address => address === url || localeCopyOf(address)?.key === page)
    .map(address => ({ url: address, locale: localeCopyOf(address)?.locale ?? null }));
  // What the copies say of each other: a recorded redirect (final) or a declared <link rel=canonical> (canonical, from a
  // copy the browser opened) that names ANOTHER copy. Exactly one named copy is the canonical; none, or two different
  // ones, is no canonical (a guess would be needed).
  const named = new Set();
  for (const copy of copies) for (const said of [record.entries[copy.url]?.final, record.entries[copy.url]?.canonical]) {
    if (typeof said === 'string' && said !== copy.url && copies.some(other => other.url === said)) named.add(said);
  }
  return { copies, canonical: named.size === 1 ? [...named][0] : null };
}

// The site's subdomains the map knows (section 4.2), the site's own name first.
export function siteMapSubdomains(record) {
  const hosts = new Set();
  for (const address of [...(record?.origins ?? []), ...Object.keys(record?.entries ?? {})]) {
    try { const { hostname } = new URL(address); if (siteOfAddress(address) === record.site) hosts.add(hostname); } catch { /* skipped */ }
  }
  return [...hosts].sort((a, b) => a.length - b.length || (a < b ? -1 : 1)).slice(0, SITE_MAP_V1.subdomains);
}

// What a source hands back (the interface at the top), turned into changes for the fold. Anything outside the shape is
// dropped; `evidence` is the source's own and is not kept.
export function sourceChanges(from, reported, at) {
  if (!SITE_MAP_V1.sources.includes(from) || !Array.isArray(reported)) return [];
  const changes = [];
  for (const row of reported.slice(0, SITE_MAP_V1.addresses)) {
    if (row === null || typeof row !== 'object') continue;
    const source = SITE_MAP_V1.sources.includes(row.from) ? row.from : from;
    const prov = SITE_MAP_PROVENANCE.includes(row.provenance) ? { provenance: row.provenance } : {};
    if (typeof row.search === 'string') changes.push({ at, from: source, search: row.search, ...prov });
    else if (typeof row.url === 'string') changes.push({ at, from: source, url: row.url, ...(typeof row.words === 'string' ? { words: row.words } : {}),
      ...(typeof row.kind === 'string' ? { kind: row.kind } : {}), ...(typeof row.region === 'string' ? { region: row.region } : {}),
      ...(typeof row.final === 'string' ? { final: row.final } : {}), ...(row.authRequired === true ? { authRequired: true } : {}), ...prov });
    else if (typeof row.origin === 'string') changes.push({ at, origin: row.origin, ...prov });
  }
  return changes;
}
