// The page's address as a witness of an applied criterion (FILTERFIX36, 10 Nov 2026).
//
// A live probe of seven results pages found one fact that separated "applied" from "not applied" on every one: the
// address. A query word (?brand=Sony, ?sort_by=price&sort_order=ascending), a path step or a part of one
// (/d/united-states--colorado/events--this-weekend/), a pair inside one value (?CN=Gender:Mens+Brand:Calvin Klein)
// or the fragment said the filter while the control that set it sat in a closed panel, or was no control the reader
// knows. This is the one function that reads that fact: refine's final read uses it to keep a verdict it had proven
// (browser-page-facets), and a finish check can use the same.
//
// addressWitness(condition, href, { before }) → { held, by }
//   condition  what the criterion is, in words: { words, numbers, names, keys, on, named, sort, parts, side }
//                words    an option's shown words and its own value attribute ("Calvin Klein", "calvin-klein")
//                numbers  a range's bounds
//                names    the facet's title and its controls' own names ("Brand", "brand_id"): what a key must say
//                keys     true for a yes/no toggle whose words may be the key itself (?free_shipping=true)
//                on       the toggle's asked state (true when not given): with `keys`, a key that names the toggle
//                         carries it only with a value that says that state (true, 1, on, yes / false, 0, off, no); an
//                         empty or bare key says neither. Asked off, nothing else carries it (the option's own words in
//                         the address say it is on)
//                named    true when only a key or a step that names the facet may count
//                sort     { field, dir }: what a sort orders by ("price") and which way ("asc", "desc" or null)
//                parts    the WHOLE criterion (B3, the 0.10.0 review F1): every requested option, every bound side,
//                         each a condition of its own read over the fields beside `parts` ({ words } or
//                         { numbers, side }); held only when every part is carried. None, or more than 24: held false
//                side     'min' or 'max': the bound a part's number is; a key that names only the other side ("maxPrice"
//                         for a minimum) never carries it
//   href       the address now
//   before     REQUIRED: the address before the criterion was applied. Only what was added since counts (the
//              direction of a sort is read from the whole address now). Without it the answer is held: false
//   held       true: the address carries the criterion. false: this address does not witness it — NEVER "it is not
//              applied" (most pages keep some filters out of their address).
//   by         'word' | 'pair' | 'step' | 'part' | 'sort' | null: where it was read
//
// General rules, no site in any of them:
//   - a value is carried by a query word's value, by a `name:value` pair inside one value, by a path step, or by a
//     part of a step that its own joiner (--, ~, __) sets off, when it holds the run of the value's words (or their
//     joined form);
//   - under a key or step that says nothing of the facet, only the value WHOLE counts; a short value (two characters,
//     one or two digits) and a small number count only under a key that names the facet;
//   - a key is read as its words: brand_id, brandId and "Brand ID" name the same facet; plurals fold;
//   - a key that names the page's search (q, query, search, keyword) never witnesses a filter: ?q=sony says nothing of
//     a Brand "Sony"; nor does a key that names a session or a token;
//   - a one-letter key (?s=…, ?b=…) witnesses only what was added since `before`, or a sort whose value is the option
//     whole: the same letter is a search box on one site and a sort on another;
//   - a sort is also carried by its sense: a word under a key that names sort or order holds the field, and no word
//     under such a key, or under a key that names a direction (dir, direction), says the other direction;
//   - never a witness: a key that names tracking or referral (utm_*, ref, source, campaign…), a key that names paging
//     or a page's size (page, size, limit, offset, start…) unless it names the facet, and a path step straight after
//     a step that names a search (/search/sony says nothing of a Brand "Sony");
//   - under a key that names the facet, a value is carried only as a whole item of the value (items are set off by
//     , | ; or spaces): brand=sony-ericsson does not carry "Sony";
//   - an address longer than 4,096 characters is not read at all (held: false): every pattern here is then bounded.
// Pure: strings in, a verdict out; no page, no network, no clock, no import.

const norm = text => `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
const lower = text => norm(text).toLowerCase();
const decoded = (text, plus) => {
  try { return decodeURIComponent(plus ? `${text}`.replace(/\+/gu, ' ') : `${text}`); } catch { return `${text}`; }
};

export const ADDRESS_WITNESS_LIMIT = 4_096;

// An http(s) address as its query's words, its path's steps and its fragment (as words where it reads as words, as
// steps where it reads as a path); null for anything else, or an address that carries a user name.
function parse(href) {
  const text = `${href ?? ''}`.trim();
  if (text.length > ADDRESS_WITNESS_LIMIT) return null;
  const match = /^https?:\/\/([^/?#]*)([^?#]*)(?:\?([^#]*))?(?:#([\s\S]*))?$/iu.exec(text);
  if (!match || match[1] === '' || match[1].includes('@')) return null;
  const wordsOf = text => (text ? text.split('&').filter(Boolean).map(raw => {
    const at = raw.indexOf('=');
    return [decoded(at < 0 ? raw : raw.slice(0, at), true), at < 0 ? '' : decoded(raw.slice(at + 1), true)];
  }) : []);
  const stepsOf = text => (text ? text.split('/').map(raw => decoded(raw, false)) : []);
  const fragment = match[4] ?? '';
  // The fragment reads as query words (#a=b&c, #!/?a=b) when its first item is `key=` and it holds no second `#`.
  const body = fragment.replace(/^[!/]{0,2}\??/u, '');
  const asWords = !body.includes('#') && /^[^=&#/?]+=/u.test(body) ? body : null;
  const asPath = /^!?\/(.*)$/su.exec(fragment);
  return {
    words: [...wordsOf(match[3] ?? ''), ...(asWords !== null ? wordsOf(asWords) : [])],
    steps: stepsOf((match[2] ?? '').replace(/^\//u, '')),
    fragmentSteps: !fragment || asWords !== null ? [] : asPath ? stepsOf(asPath[1]) : [decoded(fragment, false)],
  };
}

// What `now` holds that `was` did not: a query's words as a multiset, a path's steps between the same start and end.
function addedWords(was, now) {
  const count = new Map();
  for (const [key, value] of was) count.set(`${key}\u0000${value}`, (count.get(`${key}\u0000${value}`) ?? 0) + 1);
  return now.filter(([key, value]) => {
    const id = `${key}\u0000${value}`;
    if ((count.get(id) ?? 0) === 0) return true;
    count.set(id, count.get(id) - 1);
    return false;
  });
}
function addedSteps(was, now) {
  let start = 0;
  while (start < was.length && start < now.length && was[start] === now[start]) start += 1;
  let end = 0;
  while (end < was.length - start && end < now.length - start && was[was.length - 1 - end] === now[now.length - 1 - end]) end += 1;
  return now.slice(start, now.length - end);
}

const spellingWords = text => lower(text).normalize('NFKD').replace(/\p{M}+/gu, '').replace(/['’]/gu, '').match(/[\p{L}\p{N}]+/gu) ?? [];
// A key as its words: brand_id, brandId, "Brand ID".
const keyWords = key => spellingWords(`${key ?? ''}`.replace(/([\p{Ll}\p{N}])(\p{Lu})/gu, '$1 $2'));
const fold = word => (word.length > 4 && word.endsWith('ies') ? `${word.slice(0, -3)}y` : word.length > 3 && /[^s]s$/u.test(word) ? word.slice(0, -1) : word);
const holdsRun = (have, want) => want.length > 0 && have.some((_, start) => want.every((word, index) => have[start + index] === word));
const numbersIn = text => [...`${text ?? ''}`.replace(/(\d),(?=\d{3}\b)/gu, '$1').matchAll(/\d+(?:\.\d+)?/gu)].map(match => Number(match[0]));

const QUERY_WORDS = new Set(['q', 'query', 'search', 'keyword', 'keywords', 'kw']);
const QUERY_KEYS = new Set(['term', 'terms', 'text', 'find']);
const SESSION_KEY = /(?:^|[^a-z])(?:sid|sessionid|session|sess|phpsessid|jsessionid|token|csrf|xsrf|nonce|auth|signature|sig|hmac|jwt|ticket|apikey|api_key|access_token|refresh_token|otp)(?:$|[^a-z])/iu;
const SORT_KEY_WORDS = new Set(['sort', 'sorting', 'sorted', 'sortby', 'order', 'ordering', 'orderby']);
const WAY_KEY_WORDS = new Set(['dir', 'direction', 'sortdir', 'orderdir']);
const WAY_DOWN_WORDS = new Set(['reverse', 'reversed', 'desc', 'descending']);
const WAY_UP_WORDS = new Set(['asc', 'ascending']);
const TRACKING_KEY = /^(?:utm_[a-z0-9_]+|ref|referrer|referer|source|src|campaign|medium|gclid|fbclid|msclkid|affid|affiliate|aff|tag)$/iu;
const PAGING_KEY_WORDS = new Set(['page', 'pages', 'pagesize', 'pagenum', 'pageno', 'pg', 'size', 'limit', 'offset', 'start', 'perpage', 'rows', 'skip', 'count', 'num', 'n', 'from']);
const SEARCH_STEPS = new Set(['search', 's', 'find', 'q', 'query', 'results', 'keyword', 'keywords', 'k']);
const ASCENDING = /\b(?:asc|ascending|increasing)\b|\blow(?:est)?[\s_-]*(?:to)?[\s_-]*high(?:est)?\b|\ba[\s_-]*(?:to)?[\s_-]*z\b/iu;
const DESCENDING = /\b(?:desc|descending|decreasing)\b|\bhigh(?:est)?[\s_-]*(?:to)?[\s_-]*low(?:est)?\b|\bz[\s_-]*(?:to)?[\s_-]*a\b/iu;
// A toggle's state as a value says it; and the words by which a key names one bound side of a range.
const SAYS_ON = /^(?:1|true|yes|on|checked)$/iu;
const SAYS_OFF = /^(?:0|false|no|off|unchecked)$/iu;
const MIN_SIDE_WORDS = new Set(['min', 'minimum', 'from', 'low', 'lower', 'gte', 'gt', 'start', 'least', 'over', 'above']);
const MAX_SIDE_WORDS = new Set(['max', 'maximum', 'to', 'high', 'upper', 'lte', 'lt', 'end', 'most', 'under', 'below']);
const PARTS_LIMIT = 24;
// `Name:Value` items in one value ("Gender:Mens Brand:Calvin Klein", "brand:sony|color:red").
function pairsIn(value) {
  const text = `${value ?? ''}`;
  if (!/[\p{L}][\p{L}\p{N}_ -]{0,40}:[^:/]/u.test(text) || /^[a-z][a-z0-9+.-]*:\/\//iu.test(text)) return [];
  const pairs = [];
  for (const item of text.split(/[|;,]|\s+(?=[\p{L}][\p{L}\p{N}_-]{0,40}:)/u)) {
    const at = item.indexOf(':');
    if (at > 0 && at < item.length - 1) pairs.push([item.slice(0, at).trim(), item.slice(at + 1).trim()]);
  }
  return pairs;
}

/** linkAddressReached(href, now) -> boolean. LINKFACET0104 (17 Nov 2026): the page's address `now` is the address of the
 * link `href`: the same origin and path (a trailing slash apart) and the same query once paging and tracking keys are set
 * aside (a results page often adds its own `page=1`). No word of either address is weighed: this answers only "did the
 * page go where that link points". A fragment never counts. Either address unreadable, or not http(s): false. */
export function linkAddressReached(href, now) {
  let link, page;
  try { link = new URL(`${href ?? ''}`); page = new URL(`${now ?? ''}`); } catch { return false; }
  if (!['http:', 'https:'].includes(link.protocol) || link.origin !== page.origin) return false;
  const path = url => url.pathname.replace(/\/+$/u, '') || '/';
  if (path(link) !== path(page)) return false;
  const aside = key => TRACKING_KEY.test(key) || PAGING_KEY_WORDS.has(lower(key)) || keyWords(key).some(word => PAGING_KEY_WORDS.has(word));
  const kept = url => [...url.searchParams.entries()].filter(([key]) => !aside(key)).map(([key, value]) => `${key}=${value}`).sort().join('&');
  return kept(link) === kept(page);
}

/** linkAddressTaken(href, was, now) -> boolean. LINKFACET0104: the page went from `was` to an address that carries what
 * the link `href` would add to `was`: every path step and every query pair the link's address has and `was` has not is
 * in `now`, whole. A site that follows its own link by script may keep steps the link's plain address leaves out (its
 * search words): what the link ADDS is then the whole of what can be compared. A link that adds nothing: false. Steps
 * and pairs are compared as they are written, never by their words. Paging and tracking keys are set aside. */
export function linkAddressTaken(href, was, now) {
  let link, before, page;
  try { link = new URL(`${href ?? ''}`); before = new URL(`${was ?? ''}`); page = new URL(`${now ?? ''}`); } catch { return false; }
  if (!['http:', 'https:'].includes(link.protocol) || link.origin !== page.origin || link.origin !== before.origin) return false;
  const aside = key => TRACKING_KEY.test(key) || PAGING_KEY_WORDS.has(lower(key)) || keyWords(key).some(word => PAGING_KEY_WORDS.has(word));
  const steps = url => url.pathname.split('/').filter(Boolean);
  const pairs = url => [...url.searchParams.entries()].filter(([key]) => !aside(key)).map(([key, value]) => `${key}=${value}`);
  const added = (have, had) => { const left = [...had]; return have.filter(one => { const at = left.indexOf(one); if (at < 0) return true; left.splice(at, 1); return false; }); };
  const newSteps = added(steps(link), steps(before)), newPairs = added(pairs(link), pairs(before));
  if (newSteps.length + newPairs.length === 0) return false;
  const nowSteps = steps(page), nowPairs = pairs(page);
  return added(steps(link), nowSteps).length === 0 && added(pairs(link), nowPairs).length === 0; // REVIEW remedy B: now carries the whole link
}

export function addressWitness(condition, href, { before = null } = {}) {
  const none = { held: false, by: null };
  // No address before, no witness: what the page already carried for another reason would read as the criterion's.
  if (before === null || before === undefined) return none;
  // The whole criterion: every part carried, each read as a condition of its own (never one part for another).
  if (condition !== null && typeof condition === 'object' && Array.isArray(condition.parts)) {
    const { parts, ...shared } = condition;
    if (parts.length === 0 || parts.length > PARTS_LIMIT) return none;
    let by = null;
    for (const part of parts) {
      if (part === null || typeof part !== 'object' || Array.isArray(part) || 'parts' in part) return none;
      const one = addressWitness({ ...shared, ...part }, href, { before });
      if (!one.held) return none;
      by ??= one.by;
    }
    return { held: true, by };
  }
  const now = parse(href);
  if (!now || condition === null || typeof condition !== 'object') return none;
  const was = before === null || before === undefined ? null : parse(before);
  if (before !== null && before !== undefined && !was) return none;
  const words = was ? addedWords(was.words, now.words) : now.words;
  const steps = was ? [...addedSteps(was.steps, now.steps), ...addedSteps(was.fragmentSteps, now.fragmentSteps)] : [...now.steps, ...now.fragmentSteps];
  if (words.length === 0 && steps.length === 0) return none;

  const names = new Set((condition.names ?? []).flatMap(name => keyWords(name)).filter(word => word.length >= 2).map(fold));
  const ownNames = new Set((condition.names ?? []).map(name => lower(name)).filter(Boolean));
  const naming = text => ownNames.has(lower(text)) || keyWords(text).some(word => names.has(fold(word)));
  const spellings = (condition.words ?? []).map(text => spellingWords(text)).filter(list => list.length > 0);
  const numbers = (condition.numbers ?? []).filter(value => Number.isFinite(value));
  const short = list => list.join('').length <= 2 || /^\d{1,2}$/u.test(list.join(''));
  const holdsSpelling = (text, named) => {
    const have = spellingWords(text);
    return spellings.some(want => (holdsRun(have, want) || (want.length > 1 && have.includes(want.join('')))) && (!short(want) || named));
  };
  // Under a key that names the facet a value is carried only as a whole item: the value itself, or one of its items
  // set off by , | ; or spaces ("sony,samsung", "calvin klein", "calvin-klein"; never the "sony" of "sony-ericsson").
  const holdsItem = text => [`${text ?? ''}`, ...`${text ?? ''}`.split(/[,|;]/u)].some(item => {
    const tokens = item.trim().split(/\s+/u).filter(Boolean).map(token => spellingWords(token)).filter(list => list.length > 0);
    return spellings.some(want => tokens.some((_, start) => {
      for (let end = start, have = []; end < tokens.length && have.length < want.length; end += 1) {
        have = [...have, ...tokens[end]];
        if (have.length === want.length && have.every((word, index) => word === want[index])) return true;
      }
      return want.length > 1 && tokens[start].length === 1 && tokens[start][0] === want.join('');
    }));
  });
  const holdsNumber = (text, named) => numbersIn(text).some(number => numbers
    .some(value => Math.abs(number - value) < 0.011 && (Math.abs(value) >= 100 || named)));
  const whole = text => spellings.some(want => spellingWords(text).join(' ') === want.join(' '))
    || numbers.some(value => `${text}`.trim() !== '' && Math.abs(Number(`${text}`.replace(/,/gu, '')) - value) < 0.011);
  const allowed = (text, named) => named || (condition.named !== true && whole(text));
  const carried = (text, named) => allowed(text, named) && (holdsSpelling(text, named) || holdsNumber(text, named));
  const carriedNamed = text => holdsItem(text) || holdsNumber(text, true);
  const sort = condition.sort && typeof condition.sort === 'object' && typeof condition.sort.field === 'string' && condition.sort.field
    ? { field: fold(lower(condition.sort.field)), dir: ['asc', 'desc'].includes(condition.sort.dir) ? condition.sort.dir : null } : null;
  const queryKey = key => !naming(key) && (QUERY_KEYS.has(lower(key)) || keyWords(key).some(word => QUERY_WORDS.has(word)));
  // A toggle asked off: only its key with a value that says off carries it. Asked on (or not a toggle): as ever, and
  // the toggle's own key only with a value that says on.
  const off = condition.on === false;
  const saysAsked = value => (off ? SAYS_OFF : SAYS_ON).test(norm(value));
  // A bound side: a key that names only the other side says nothing of it.
  const ownSide = condition.side === 'min' ? MIN_SIDE_WORDS : condition.side === 'max' ? MAX_SIDE_WORDS : null;
  const otherSide = condition.side === 'min' ? MAX_SIDE_WORDS : condition.side === 'max' ? MIN_SIDE_WORDS : null;
  const otherSideKey = key => otherSide !== null && keyWords(key).some(word => otherSide.has(word)) && !keyWords(key).some(word => ownSide.has(word));

  let sortField = false;
  const sortWays = new Set();
  // The direction the address says NOW, from every word it holds: a direction that did not change still says it.
  if (sort) for (const [key, value] of now.words) {
    const said = keyWords(key), plain = norm(value);
    if (said.some(word => SORT_KEY_WORDS.has(word) || WAY_KEY_WORDS.has(word))) {
      if (ASCENDING.test(value) || /[:,]\s*1$/u.test(plain)) sortWays.add('asc');
      if (DESCENDING.test(value) || /^-/u.test(plain) || /[:,]\s*-1$/u.test(plain)) sortWays.add('desc');
    }
    if (/^(?:1|true|yes|on)$/iu.test(plain) && said.some(word => WAY_DOWN_WORDS.has(word))) sortWays.add('desc');
    if (/^(?:1|true|yes|on)$/iu.test(plain) && said.some(word => WAY_UP_WORDS.has(word))) sortWays.add('asc');
  }
  // An address that says the other direction witnesses no sort of this field, by any reading of its words.
  if (sort && sort.dir !== null && sortWays.size > 0 && !(sortWays.size === 1 && sortWays.has(sort.dir))) return none;
  for (const [key, value] of words) {
    if (SESSION_KEY.test(key) || queryKey(key)) continue;
    const sortKey = keyWords(key).some(word => SORT_KEY_WORDS.has(word));
    if (sort && sortKey && spellingWords(value).map(fold).includes(sort.field)) sortField = true;
    // A key that names tracking, referral, paging or a page's size says nothing of a filter (unless it names the facet).
    if (!naming(key) && (TRACKING_KEY.test(norm(key).replace(/_+$/u, '')) || keyWords(key).some(word => PAGING_KEY_WORDS.has(word)))) continue;
    // A one-letter key says nothing of what it holds: only what was added since `before`, or a sort's option whole.
    if (norm(key).length <= 1 && was === null && !(sort && whole(value))) continue;
    if (otherSideKey(key)) continue;
    const named = naming(key) || (sort !== null && sortKey);
    if (!off && (named ? carriedNamed(value) : carried(value, false))) return { held: true, by: 'word' };
    if (condition.keys === true && holdsSpelling(key, true) && saysAsked(value)) return { held: true, by: 'word' };
    if (!off) for (const [name, inner] of pairsIn(value)) if (naming(name) && carriedNamed(inner)) return { held: true, by: 'pair' };
  }
  // (Asked off, a path that holds the toggle's words says it is on.)
  if (off) return none;
  // A step straight after a step that names a search is the search's own words, never a filter's.
  const searchStep = text => { const tokens = lower(text).split(/[^\p{L}\p{N}]+/u).filter(Boolean); return tokens.length > 0 && tokens.every(token => SEARCH_STEPS.has(token) || token === 'result'); };
  const searched = new Set();
  for (const list of [now.steps, now.fragmentSteps]) list.forEach((step, index) => { if (index > 0 && searchStep(list[index - 1])) searched.add(step); });
  for (const step of steps) {
    if (searched.has(step)) continue;
    if (carried(step, naming(step))) return { held: true, by: 'step' };
    const parts = step.split(/--+|~|__+/u).filter(Boolean);
    if (parts.length > 1 && parts.some(part => whole(part) && !short(spellingWords(part)))) return { held: true, by: 'part' };
  }
  if (sort && sortField && (sort.dir === null || sortWays.size === 0 || (sortWays.size === 1 && sortWays.has(sort.dir)))) return { held: true, by: 'sort' };
  return none;
}
