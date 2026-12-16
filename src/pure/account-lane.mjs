// ACCOUNT33 (2 Nov 2026; Project Support/pairing-2026-10-29/cut7/DESIGN-account33.md): the account lane, opened under one rule. Reader 1's
// memory, the shape learner, the probe and the hint work on logged-in pages (a Chrome page on a site the failure log classes as an account
// site; an `identityId` act, the identity kernel's own browser, stays out) with keyed digests and closed tokens only, private to this
// installation. Account-lane learner rows and rules never enter an export, learner import or a shared corpus. A word typed in the session, a
// blind-filled value and a secret field are never stored or read.
//
// Here: the lever, what a secret field is, which rows stay home, and the sealed read: an exact-control memory entry of the account lane
// holds no words. Each predicate is kept as `{ d, h, n }`: `d`, a keyed digest of the words as the confirm read folds them; `n`, their
// length in UTF-16 units; `h`, a 32-bit rolling hash masked by a keyed PRF of its digest. A read scans a document's folded text with the rolling hash
// for a window of `n` units, confirms each hit by `d` (the log's, with its key), and so finds the words on the live page, in memory, for
// that one read. A substring of the folded text, exactly as the landed read does it.
// Plain JSON in and out; no I/O, no clock (JS today, Rust later).
import { ACT_FORM_CLASSES } from './act-record.mjs';

const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const HEX32 = /^[0-9a-f]{32}$/u, HEX8 = /^[0-9a-f]{8}$/u;

/** The rollback: APC_ACCOUNT_LANE=off. Reader 1 and the shape read are off the account lane again; the seal, which only removes words, stays. */
export const accountLaneOpen = env => `${env?.APC_ACCOUNT_LANE ?? ''}`.trim().toLowerCase() !== 'off';

// The kinds an agent may be handed and type in plain sight, not secrets (the personal fill policy): its words are typed input all the same.
const NOT_SECRET_KINDS = Object.freeze(['none', 'personal-address']);
/** The receipt of an act names a field of a secret kind: a password box, a one-time code, a card, a key, a token, a declared secret. */
export function actSecretField(payload) {
  if (!object(payload)) return false;
  const kind = payload.sensitiveKind;
  return payload.type === 'password' || typeof kind === 'string' && kind !== '' && !NOT_SECRET_KINDS.includes(kind);
}
/** A row of an act on a secret field: the writer's mark. */
export const actSecretRow = row => row?.control?.secret === true;

/** A row that stays in this installation: of the account lane, or of a site in `accountSites` (a Set: membership outlives the row's own lane). */
export function accountRow(row, accountSites = new Set()) {
  if (!object(row)) return false;
  if (row.op?.lane === 'account' || row.lane === 'account') return true;
  return typeof row.where?.site === 'string' && accountSites.has(row.where.site);
}
/** One tally line of the same: a tally row is split, never kept or dropped whole. */
export const accountTallyLine = (line, accountSites = new Set()) => line?.lane === 'account' || typeof line?.site === 'string' && accountSites.has(line.site);
/** A row that carries a learned rule's state or a transition of one. */
export const learnedRuleRow = row => row?.kind === 'log' && /^(?:shape|route)\.(?:promoted|demoted)$/u.test(row.cls?.id ?? '');

// The sealed read.
export const SEALED_CONDITIONS = Object.freeze(['shows', 'gone']);
// At most this many rolling-hash hits are confirmed per scan (a true hit ends the scan; only a collision continues it).
export const SEALED_CANDIDATES = 64;
// The longest words an account-lane entry keeps, in UTF-16 units (a confirm's own bound is the validator's).
export const SEALED_WORDS_MAX = 2048;
/** The words as the confirm read folds them (owner `confirmWords`, pinned equal by test). */
export const sealedFold = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
/** The polynomial hash of a string under a 32-bit odd base, in 8 hex. */
export function sealedRoll(text, base) {
  let roll = 0;
  for (let i = 0; i < text.length; i++) roll = (Math.imul(roll, base) + text.charCodeAt(i)) | 0;
  return (roll >>> 0).toString(16).padStart(8, '0');
}
/** Every offset (at most `limit`) at which a window of `n` units of `text` has the rolling hash `h`. Linear in the text. */
export function sealedCandidates({ text, n, h, base, limit = SEALED_CANDIDATES } = {}) {
  const out = [];
  if (typeof text !== 'string' || !Number.isSafeInteger(n) || n < 1 || n > text.length || !Number.isSafeInteger(base) || !HEX8.test(h ?? '')) return out;
  const wanted = Number.parseInt(h, 16) | 0;
  let top = 1, roll = 0;
  for (let k = 1; k < n; k++) top = Math.imul(top, base);
  for (let i = 0; i < n; i++) roll = (Math.imul(roll, base) + text.charCodeAt(i)) | 0;
  for (let at = 0; ; at++) {
    if (roll === wanted) { out.push(at); if (out.length >= limit) return out; }
    if (at + n >= text.length) return out;
    roll = (Math.imul((roll - Math.imul(text.charCodeAt(at), top)) | 0, base) + text.charCodeAt(at + n)) | 0;
  }
}
const sealedWordsValid = one => object(one) && Object.keys(one).length === 3 && HEX32.test(one.d ?? '') && HEX8.test(one.h ?? '')
  && Number.isSafeInteger(one.n) && one.n >= 1 && one.n <= SEALED_WORDS_MAX;
/** A spec the memory may hold on the account lane: `{ sealed: { shows?, gone?, formClass }, timeoutMs? }`, digests and closed tokens only. */
export function sealedSpecValid(spec) {
  if (!object(spec) || !object(spec.sealed) || Object.keys(spec).some(key => !['sealed', 'timeoutMs'].includes(key))) return false;
  if (spec.timeoutMs !== undefined && !(Number.isSafeInteger(spec.timeoutMs) && spec.timeoutMs >= 0)) return false;
  const { sealed } = spec;
  if (Object.keys(sealed).some(key => ![...SEALED_CONDITIONS, 'formClass', 'v'].includes(key)) || !ACT_FORM_CLASSES.includes(sealed.formClass)
    || sealed.v !== undefined && sealed.v !== 2) return false;
  const named = SEALED_CONDITIONS.filter(key => sealed[key] !== undefined);
  return named.length > 0 && named.every(key => sealedWordsValid(sealed[key]));
}
/** The same predicate: the same conditions under the same digests. Its time limit and its form class are not the predicate. */
export function sameSealedSpec(a, b) {
  if (!sealedSpecValid(a) || !sealedSpecValid(b)) return false;
  if ((a.sealed.v ?? 1) !== (b.sealed.v ?? 1)) return false;
  return SEALED_CONDITIONS.every(key => a.sealed[key]?.d === b.sealed[key]?.d);
}
