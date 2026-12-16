// PAGECOUNTER0105 (0.10.5, the page-change counter; design: engine-0105-2026-11-17/reliability-1119/pagecounter/
// PAGECOUNTER-DESIGN.md §1): the token a content revision is, and the one comparison a consumer may make of two.
//
// A token says, for the main document as APC's isolated world watched it: which continuous watch (`watch`, a random id
// made in the page with the record), how many changes it has counted (`rev`, never reset within a watch), the document
// (`doc`: the committed document id) and its same-document navigations (`nav`), and the closed words (`unseen`) that say
// why nothing may be skipped on it. There is no third answer: sameContent is true only when everything it compares is
// equal and observable; false means "do the work, exactly as today".
//
// Pure: no I/O, no clock. The runtime makes the tokens (runtime.contentRevision); a reader's synchronous stamp is made
// in the page and completed here (completeStamp).

export const CONTENT_REVISION_SCHEMA = 'apc-content-revision.v1';
export const CONTENT_REVISION_SCOPES = Object.freeze(['main']);

// The closed list of words a token may carry in `unseen` (design §3.3, with the corrections of 2026-11-21: `scrolling`).
// Persistent marks are re-read at each read; per-read marks say only of that read.
export const CONTENT_UNSEEN_WORDS = Object.freeze([
  'animating', // a running animation or transition at the read
  'scrolling', // a scroll seen and its scrollend not yet (within 1 s of the last scroll event)
  'canvas', // a shown canvas: its pixels change with no record
  'media', // a shown, playing video; a shown object or embed
  'closed_shadow', // the proxy: a shown custom element with no open root (D6)
  'shadow_cap', // more open roots than the record observes (128), or a walk past its bound
  'controls_cap', // more controls than the control digest reads (4,000)
  'too_large', // more elements than the sweep reads (60,000)
  'no_frame', // afterFrame asked and no rendering update came in 50 ms
  'hidden', // the document is hidden: no rendering update, no scroll or resize events
  'new_watch', // the record was made by this read: nothing before it was watched
  'no_watch', // a stamp found no record
  'region_gone', // a region asked by id is no longer kept by the record
  'not_isolated', // no page call: the view is not APC's isolated world (a non-Chromium kernel, the R3 profile, a driver layer)
  'walled', // no page call: a challenge shown to a person, or a refused main document (403, 429, 503)
  'unanswered', // the page call made no answer in time, or failed
  'replaced', // the main document changed during the read
]);
const WORDS = new Set(CONTENT_UNSEEN_WORDS);
const READS = new Set(['read', 'unread', 'replaced']);

const frozenWords = words => Object.freeze([...new Set((Array.isArray(words) ? words : [])
  .filter(word => typeof word === 'string' && WORDS.has(word)))].sort());
const safeInt = value => (Number.isSafeInteger(value) ? value : null);
const finite = value => (Number.isFinite(value) ? Math.round(value) : null);

// The region a stamp was asked for (the found values' scrollable ancestors, up through open-root hosts): its id in the
// record and a digest of their scroll offsets. A token taken later with the same region id re-reads those offsets.
function regionOf(region) {
  if (!region || typeof region !== 'object') return null;
  if (typeof region.id !== 'string' || region.id === '' || typeof region.digest !== 'string' || region.digest === '') return null;
  return Object.freeze({ id: region.id, digest: region.digest, count: safeInt(region.count) ?? 0 });
}

function kindsOf(kinds) {
  if (!kinds || typeof kinds !== 'object') return Object.freeze({});
  const out = {};
  for (const key of Object.keys(kinds).sort()) if (/^[a-z]{1,16}$/u.test(key) && Number.isSafeInteger(kinds[key])) out[key] = kinds[key];
  return Object.freeze(out);
}

// The one token shape (frozen). Fields not given are null; `observable` is "no words", always derived.
export function contentRevisionToken(fields = {}) {
  const read = READS.has(fields.read) ? fields.read : 'unread';
  let unseen = frozenWords(fields.unseen);
  // An unread or replaced token is never observable, whatever it was given.
  if (read === 'unread' && unseen.length === 0) unseen = frozenWords(['unanswered']);
  if (read === 'replaced' && !unseen.includes('replaced')) unseen = frozenWords([...unseen, 'replaced']);
  return Object.freeze({
    schema: CONTENT_REVISION_SCHEMA,
    read,
    scope: 'main',
    doc: safeInt(fields.doc),
    nav: safeInt(fields.nav),
    watch: typeof fields.watch === 'string' && fields.watch !== '' ? fields.watch : null,
    rev: safeInt(fields.rev),
    since: finite(fields.since),
    changedAt: finite(fields.changedAt),
    at: finite(fields.at),
    framed: fields.framed === true,
    observable: unseen.length === 0,
    unseen,
    region: regionOf(fields.region),
    kinds: kindsOf(fields.kinds),
    pageMs: Number.isFinite(fields.pageMs) ? Math.round(fields.pageMs * 100) / 100 : null,
    callbackMs: Number.isFinite(fields.callbackMs) ? Math.round(fields.callbackMs * 100) / 100 : null,
  });
}

// A token that made no page call (not isolated, walled) or whose call did not answer.
export const unreadContentRevision = (unseen, { doc = null, nav = null, at = null } = {}) =>
  contentRevisionToken({ read: 'unread', unseen: typeof unseen === 'string' ? [unseen] : unseen, doc, nav, at });

const sameRegion = (before, after) => (before == null
  ? true
  : after != null && before.id === after.id && before.digest === after.digest);

// THE comparison (design §1.3): true only when both tokens read the page, both are observable, both are of one scope,
// one document, one navigation, one continuous watch, the same count, and the deciding token (`after`) was taken after a
// rendering update. A region the vouching token (`before`) carries must be re-read equal by the deciding one.
export function sameContent(before, after) {
  return before?.read === 'read' && after?.read === 'read'
    && before.observable === true && after.observable === true
    && Array.isArray(before.unseen) && before.unseen.length === 0
    && Array.isArray(after.unseen) && after.unseen.length === 0
    && before.scope === after.scope && CONTENT_REVISION_SCOPES.includes(before.scope)
    && Number.isSafeInteger(before.doc) && before.doc === after.doc
    && Number.isSafeInteger(before.nav) && before.nav === after.nav
    && typeof before.watch === 'string' && before.watch !== '' && before.watch === after.watch
    && Number.isSafeInteger(before.rev) && before.rev === after.rev
    && after.framed === true
    && sameRegion(before.region, after.region);
}

// The words, for journals (C4): a token's own, or why there is no token.
export function contentUnseen(token) {
  if (!token || typeof token !== 'object' || token.schema !== CONTENT_REVISION_SCHEMA) return Object.freeze(['unanswered']);
  return frozenWords(token.unseen);
}

// A reader's synchronous stamp (made in the page by PAGE_STAMP_SOURCE, src/browser-page-counter.mjs), completed with the
// document fields the owner took from runtime.pageRevision() before and after the read (design §1.2), and the runtime's
// clock when the reply came (`atMs`). A document or navigation that moved across the read makes it `replaced`.
export function completeStamp(stamp, { before = null, after = null, atMs = null } = {}) {
  const doc = safeInt(before?.committedDocumentId);
  const nav = safeInt(before?.navigationEpoch);
  if (!before || !after) return unreadContentRevision('unanswered', { doc, nav, at: atMs });
  if (after.committedDocumentId !== before.committedDocumentId || after.navigationEpoch !== before.navigationEpoch
    || before.navigationPending === true || after.navigationPending === true) {
    return contentRevisionToken({ read: 'replaced', unseen: ['replaced'], doc, nav, at: atMs });
  }
  if (!stamp || typeof stamp !== 'object' || stamp.v !== 1) return unreadContentRevision('unanswered', { doc, nav, at: atMs });
  const at = Number.isFinite(atMs) ? atMs : null;
  return contentRevisionToken({
    read: 'read', doc, nav, at,
    watch: stamp.watch, rev: stamp.rev, unseen: stamp.unseen, framed: false, region: stamp.region,
    since: at !== null && Number.isFinite(stamp.ageMs) ? at - stamp.ageMs : null,
    changedAt: at !== null && Number.isFinite(stamp.changedAgoMs) ? at - stamp.changedAgoMs : null,
    kinds: stamp.kinds, pageMs: stamp.pageMs, callbackMs: stamp.callbackMs,
  });
}
