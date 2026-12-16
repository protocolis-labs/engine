// C4 FILTER-ELSEWHERE (0.10.4, item filter-elsewhere): ONE note with TWO triggers, said in refine's reply once per page.
// A refine that finds no such filter on this page, while the same list shows the filter elsewhere:
//   1. HELD: the SEARCH WORDS already hold the asked value (the address's search keys, or the last search's words while
//      still on its landing address), so the facet for it has vanished; and/or links on this page set the asked facet to
//      the asked value in their OWN address. The reply names up to three such links with a ready call, else the
//      category-only search.
//   2. CATEGORY: the agent's own refine came back not_offered on a COMPLETE read, and the page's result cards share one
//      link (not nav, not this page) whose words overlap the search words: the same list's category page, with a
//      clickPhrase ready call.
// Pure: no DOM, no clock. The page read is `linksReadSource()` (read-only, bounded); the named-field test
// (namedFacetURLCarries) comes in as `carries`. Said as words only: nothing is pressed, no verdict changes, no finding.

const squash = value => `${value ?? ''}`.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
const fold = word => (word.length > 3 && word.endsWith('s') ? word.slice(0, -1) : word);
const wordsOf = value => squash(value).split(' ').filter(Boolean).map(fold);
const STOP = new Set(['a', 'an', 'the', 'of', 'for', 'to', 'in', 'on', 'at', 'by', 'and', 'or', 'with', 'from', 'near', 'me']);
const SEARCH_KEY = /^(?:q|query|search|searchterm|search_?query|search_?text|search_?terms?|keywords?|k|kw|term|terms|text|s|find|find_?desc|what|ntt)$/iu;
const NOT_SEARCH = /(?:^|[_-])(?:utm|campaign|source|ref|token|session)(?:$|[_-])/iu;
const MAX_LINKS = 3;

/** The search words an address carries: the values of its search-word keys (never a tracking key). */
export function addressSearchWords(address) {
  let url; try { url = new URL(address); } catch { return []; }
  const out = [];
  for (const [key, value] of [...url.searchParams].slice(0, 100)) if (SEARCH_KEY.test(key) && !NOT_SEARCH.test(key) && value.length <= 200) out.push(value);
  return out;
}

/** Whether `words` holds the whole phrase `value` (word for word, in order; "klein" alone never holds "calvin klein"). */
export function holdsPhrase(words, value) {
  const have = wordsOf(words), want = wordsOf(value);
  if (want.length === 0 || want.length > have.length) return false;
  for (let i = 0; i + want.length <= have.length; i += 1) if (want.every((word, j) => have[i + j] === word)) return true;
  return false;
}

const sameAs = (a, b) => { try { const x = new URL(a), y = new URL(b); x.hash = ''; y.hash = ''; return x.href === y.href; } catch { return false; } };
const origin = href => { try { return new URL(href).origin; } catch { return null; } };

// A link's other named facet fields, for the agent to choose by ("Gender: Mens, Brand: Calvin Klein").
function fieldsOf(href) {
  let url; try { url = new URL(href); } catch { return ''; }
  const out = [];
  for (const [key, value] of [...url.searchParams].slice(0, 100)) {
    if (SEARCH_KEY.test(key) || NOT_SEARCH.test(key) || /^(?:page|limit|offset|sort)/iu.test(key)) continue;
    const inner = value.split(/[|;,]|\s+(?=[\p{L}][\p{L}\p{N}_-]{0,40}:)/u).map(part => part.trim()).filter(part => /^[^:]{1,40}:[^:]{1,80}$/u.test(part));
    if (inner.length > 0) for (const part of inner) out.push(part.replace(':', ': '));
    else if (value.length <= 40) out.push(`${key}: ${value}`);
  }
  return out.slice(0, 4).join(', ');
}
const clip = (text, n) => `${text ?? ''}`.replace(/\s+/gu, ' ').trim().slice(0, n);

/**
 * The criteria a refine reply leaves with no such filter: { name, value, complete }. Sort and ok ones are not here.
 * `reason` not_offered/not_found only; `complete` is true only for not_offered on a complete read.
 */
export function absentCriteria(reply) {
  if (!reply || typeof reply !== 'object' || reply.ok === true || !Array.isArray(reply.criteria)) return [];
  const complete = reply.inventory?.complete === true;
  const out = [];
  for (const one of reply.criteria.slice(0, 12)) {
    if (!one || typeof one.name !== 'string' || /^sort/iu.test(one.name) || one.option !== undefined) continue;
    if (one.reason !== 'not_offered' && one.reason !== 'not_found') continue;
    const asked = Array.isArray(one.asked) ? one.asked : [one.asked];
    if (asked.length !== 1 || typeof asked[0] !== 'string' || asked[0].length === 0 || asked[0].length > 80) continue;
    out.push({ name: one.name, value: asked[0], complete: complete && one.reason === 'not_offered' });
  }
  return out;
}

/**
 * The note for a refine reply, or null. Inputs:
 *   criteria: absentCriteria(reply); address: the page's address now;
 *   searchWords: [text] (the last search's words, only when still on its landing address);
 *   read: the page read ({ box: [text], cards: n, links: [{ t, h, c, n }] }) or null;
 *   carries(href, { name, value }): the named-field test.
 */
export function filterElsewhere({ criteria = [], address = null, searchWords = [], read = null, carries = () => false } = {}) {
  if (typeof address !== 'string') return null;
  const links = Array.isArray(read?.links) ? read.links.filter(link => link && typeof link.t === 'string' && typeof link.h === 'string') : [];
  const here = origin(address);
  const words = [...addressSearchWords(address), ...searchWords.filter(text => typeof text === 'string')];
  const boxWords = [...(Array.isArray(read?.box) ? read.box : []), ...words].map(text => clip(text, 200)).filter(Boolean);
  const notes = [];
  for (const need of criteria.slice(0, 3)) {
    // The page's own address already sets this facet: the filter is on (a category page that IS the filter).
    if (carries(address, need)) continue;
    const held = words.find(text => holdsPhrase(text, need.value)) ?? null;
    const named = [];
    const seen = new Set();
    for (const link of links) {
      if (named.length >= MAX_LINKS) break;
      if (origin(link.h) !== here || sameAs(link.h, address) || seen.has(link.h)) continue;
      if (!clip(link.t, 60) || !carries(link.h, need)) continue;
      seen.add(link.h);
      const fields = fieldsOf(link.h);
      named.push({ text: clip(link.t, 60), ...(fields ? { fields } : {}), call: { op: 'clickPhrase', text: clip(link.t, 60) } });
    }
    if (held !== null || named.length > 0) {
      const rest = held === null ? '' : wordsLeft(held, need.value);
      notes.push({ kind: 'held', criterion: need.name, value: need.value, ...(held !== null ? { words: clip(held, 80) } : {}),
        ...(named.length > 0 ? { links: named } : rest ? { call: { op: 'search', text: rest } } : {}) });
      continue;
    }
    if (!need.complete) continue;
    const category = categoryLink({ links, read, address, boxWords });
    if (category) notes.push({ kind: 'category', criterion: need.name, value: need.value, link: category.text, call: { op: 'clickPhrase', text: category.text } });
  }
  return notes.length > 0 ? notes.slice(0, 3) : null;
}

// The search words with the asked value taken out ("Men's Calvin Klein" less "Calvin Klein"): the category-only search.
function wordsLeft(text, value) {
  const want = squash(value).split(' ').map(fold);
  const tokens = `${text}`.split(/\s+/u).filter(Boolean);
  const keyOfToken = token => fold(squash(token));
  for (let i = 0; i + want.length <= tokens.length; i += 1) {
    if (want.every((word, j) => keyOfToken(tokens[i + j]) === word)) return clip([...tokens.slice(0, i), ...tokens.slice(i + want.length)].join(' '), 80);
  }
  return '';
}

// The same list's category page: a link shared by at least half the result cards (at least 2) with ONE destination,
// not nav/header/footer/filter, not this page, whose words share a content word with the search words.
function categoryLink({ links, read, address, boxWords }) {
  const cards = Number.isInteger(read?.cards) ? read.cards : 0;
  if (cards < 2) return null;
  const search = new Set(boxWords.flatMap(text => wordsOf(text)).filter(word => !STOP.has(word)));
  if (search.size === 0) return null;
  const pick = [];
  for (const link of links) {
    if (link.n === true || !Number.isInteger(link.c) || link.c < 2 || link.c * 2 < cards) continue;
    if (origin(link.h) !== origin(address) || sameAs(link.h, address)) continue;
    const text = clip(link.t, 60);
    if (!text || !wordsOf(text).some(word => !STOP.has(word) && search.has(word))) continue;
    pick.push({ text, href: link.h, c: link.c });
  }
  // One destination: two different addresses shared by the cards make it ambiguous, never a pick.
  const places = new Set(pick.map(link => link.href.replace(/#.*$/u, '')));
  if (places.size !== 1) return null;
  return pick.sort((a, b) => b.c - a.c)[0];
}

/** The lines of a note, for the client's render (one per criterion). */
export function filterElsewhereLines(notes) {
  if (!Array.isArray(notes)) return [];
  const lines = [];
  for (const note of notes.slice(0, 3)) {
    if (!note || typeof note.criterion !== 'string' || typeof note.value !== 'string') continue;
    const what = `${JSON.stringify(note.criterion)} ${JSON.stringify(note.value)}`;
    if (note.kind === 'category' && typeof note.link === 'string') {
      lines.push(`this list offers no ${JSON.stringify(note.criterion)} filter here; the same results' category page may: link ${JSON.stringify(note.link)} — ${JSON.stringify(note.call)}`);
    } else if (note.kind === 'held') {
      const head = typeof note.words === 'string'
        ? `this page's search words ${JSON.stringify(note.words)} already hold ${JSON.stringify(note.value)}, and refine found no ${JSON.stringify(note.criterion)} filter here`
        : `refine found no ${JSON.stringify(note.criterion)} filter for ${JSON.stringify(note.value)} here`;
      if (Array.isArray(note.links) && note.links.length > 0) {
        const named = note.links.map(link => `${JSON.stringify(link.text)}${link.fields ? ` (${link.fields})` : ''} — ${JSON.stringify(link.call)}`).join('; ');
        lines.push(`${head}; links here that set ${what}: ${named}`);
      } else if (note.call) lines.push(`${head}; the category words alone show the filter: ${JSON.stringify(note.call)}`);
      else lines.push(`${head}; a list of the category words alone, or the site's browse path, may show the ${JSON.stringify(note.criterion)} filter`);
    }
  }
  return lines;
}

/**
 * The one bounded, read-only page read (a function body for the engine's pageReadBounded, in APC's world, under 4096 characters): the
 * search box's words, the page's result-card count and shown same-origin links (at most 400) with the number of result
 * cards each sits in and whether it sits in nav, header, footer, a side panel, a form or a filter. Reads text and
 * addresses only: never a value of a password, hidden or card field; no click, no input, no write.
 */
export function linksReadSource() {
  return `const Z='nav,header,footer,aside,form,[role=search],[role=navigation],[class*=filter],[class*=facet]',C='article,li,[role=listitem],[class*=result],[class*=card]',T=s=>String(s||'').replace(/\\s+/g,' ').trim(),began=performance.now(),late=()=>performance.now()-began>250;
const ok=c=>c&&!c.closest(Z)&&c.parentElement&&c.parentElement.querySelectorAll(':scope>'+c.tagName.toLowerCase()).length>=3;
const box=[...document.querySelectorAll('input[type=search],input[role=searchbox],input[name=q],input[name=query],input[name=search],input[name=keyword],[role=searchbox]')].slice(0,4).map(e=>T(e.value||e.textContent).slice(0,200)).filter(Boolean);
const by=new Map(),counts=new Map(),links=[];let cards=0;
const as=document.querySelectorAll('a[href]');
for(let i=0;i<as.length&&i<1500&&links.length<400;i++){if(i%32===0&&late())break;const a=as[i],r=a.getBoundingClientRect();
if(r.width<=0||r.height<=0||!/^https?:/.test(a.href)||a.origin!==location.origin)continue;
const t=T(a.getAttribute('aria-label')||a.textContent).slice(0,80);if(!t)continue;
const h=a.href.slice(0,400),c=a.closest(C),card=ok(c)?c:null;
if(card){let s=by.get(h);if(!s)by.set(h,s=new Set());s.add(card);const n=counts.get(card.parentElement)||new Set();n.add(card);counts.set(card.parentElement,n);cards=Math.max(cards,n.size)}
links.push({t,h,n:!!a.closest(Z)});}
for(const l of links)l.c=(by.get(l.h)||{size:0}).size;
return{box,cards,links};`;
}
