// Receipt wording that sits beside code other tests pin byte for byte (the
// address projection in apc-receipt-projection.mjs, the owner's finish case),
// kept in a module of its own so that code stays as it is. Pure: no engine
// state, no page call.
import { projectActReceipt, projectReceiptText } from './apc-receipt-projection.mjs';
import { isFailureAddressLiteral } from './pure/failure-address.mjs';

// The raw query syntax distinguishes a bare token from a parameter with an
// empty value. Only names are decoded; values and fragments never enter the
// result. Deduplicate names before the eight-name limit and privacy mask.
function receiptQueryNames(value) {
  if (typeof value !== 'string') return [];
  let address;
  try { address = new URL(value); } catch { return []; }
  if (!['http:', 'https:'].includes(address.protocol) || !address.search) return [];
  const names = [], seen = new Set();
  for (const part of address.search.slice(1).split('&')) {
    if (!part) continue;
    const equal = part.indexOf('=');
    const raw = equal < 0 ? part : part.slice(0, equal);
    let key;
    try { key = decodeURIComponent(raw.replace(/\+/gu, ' ')); } catch { key = raw; }
    if (seen.has(key)) continue;
    seen.add(key);
    if (names.length === 8) { names.push('…'); break; }
    names.push(equal >= 0 && isFailureAddressLiteral(key.toLowerCase()) ? key : '…');
  }
  return names;
}

// A {from, to} pair whose sides differed before the address projection and
// read the same after it is marked `redacted`: the projection must not make a
// real change look like none. Only the projected copy is written; parts the
// projection passes through unchanged (a read's view, failedCalls) are the
// payload's own objects and are skipped.
function markRedacted(value, projected) {
  if (value === projected || value === null || projected === null
    || typeof value !== 'object' || typeof projected !== 'object') return;
  if (Array.isArray(value)) {
    if (Array.isArray(projected)) value.forEach((item, index) => markRedacted(item, projected[index]));
    return;
  }
  for (const [name, item] of Object.entries(value)) markRedacted(item, projected[projectReceiptText(name)]);
  if (typeof value.from === 'string' && typeof value.to === 'string'
    && value.from !== value.to && projected.from === projected.to) projected.redacted = true;
}
export function projectActReceiptMarked(payload, command, viewCommand = null) {
  const projected = projectActReceipt(payload, command, viewCommand);
  markRedacted(payload, projected);
  // Projection identity supplies the pinned ACT_OPS gate. Account receipts
  // are outside this rule, including ordinary op aliases with identityId.
  // Add only to the delivery copy's top-level page, never to nested addresses.
  if (projected !== payload && typeof command?.identityId !== 'string' && !command?.op?.startsWith('identity')
    && projected?.page && typeof projected.page === 'object' && !Array.isArray(projected.page)) {
    const query = receiptQueryNames(payload?.page?.url);
    if (query.length) projected.page.query = query;
  }
  return projected;
}

// The last look an op showed evidence with (browser-page-overlays:
// showEvidence), kept on the op itself, off its enumerable fields.
const EVIDENCE_LOOK = Symbol('evidenceLook');
export function noteEvidenceLook(op, look) {
  try {
    if (op && typeof op === 'object') Object.defineProperty(op, EVIDENCE_LOOK, { value: look, enumerable: false, configurable: true });
  } catch { /* An op that takes no note keeps no look. */ }
  return look;
}
export const evidenceLookOf = op => (op && typeof op === 'object' ? op[EVIDENCE_LOOK] ?? null : null);
// A1 (FINISHCARD): the owner's wrapper ASKS, on the op, that the finish's judged looks also read the card each shown
// value stands in (browser-page-overlays: cardAround); the look keeps what it read on the op the same way, `[{ value,
// ...card }]`, as its last judged look read it. Read back by the wrapper; on no reply and in no journal.
const EVIDENCE_CARDS_ASKED = Symbol('evidenceCardsAsked');
export function askEvidenceCards(op) {
  try {
    if (op && typeof op === 'object') Object.defineProperty(op, EVIDENCE_CARDS_ASKED, { value: true, enumerable: false, configurable: true });
  } catch { /* An op that takes no note is asked nothing. */ }
}
export const evidenceCardsAsked = op => (op && typeof op === 'object' ? op[EVIDENCE_CARDS_ASKED] === true : false);
const EVIDENCE_CARDS = Symbol('evidenceCards');
export function noteEvidenceCards(op, cards) {
  try {
    if (op && typeof op === 'object') Object.defineProperty(op, EVIDENCE_CARDS, { value: cards, enumerable: false, configurable: true });
  } catch { /* An op that takes no note keeps no cards. */ }
  return cards;
}
export const evidenceCardsOf = op => (op && typeof op === 'object' ? op[EVIDENCE_CARDS] ?? null : null);

// A finish that carries an ad-wall record: `cleared` is worded from that
// finish's own final look. The check made before the look is historical; its
// uncleared claim cannot survive a clear whole-page look, and an incomplete
// look cannot establish clearance. Without a look the record stands as given.
export function finishWallReceipt(answer, seen) {
  const adWall = answer?.adBlockWall;
  if (!adWall || typeof adWall !== 'object' || !seen) return answer;
  const { next, cause, ...wall } = adWall;
  const cleared = seen.unknown === true || seen.complete === false || seen.frame || answer.navigated || !Array.isArray(seen.overlays)
    ? 'unconfirmed' : !(seen.adBlock || seen.overlays.some(layer => layer.kind === 'adblock'));
  return { ...answer, adBlockWall: { ...wall, cleared,
    ...(cleared !== true && cause ? { cause } : {}), ...(cleared !== true && next ? { next } : {}) } };
}
