// Automatic eligibility is separate from explicit replay's counters and locks.
// The recipe envelope identifies an automatic recording even before teaching,
// or if either sidecar later becomes unreadable. Neither file holds run data.
import fs from 'node:fs/promises';
import { siteOfAddress } from './pure/task-scope.mjs';
import path from 'node:path';
import { createCipheriv, createDecipheriv, createHmac, randomUUID } from 'node:crypto';

export const warmSeal = record => `${record.recipe.recordDigest}.${record.sealedAt}`;
export const warmSidecars = ['warm.json', 'warm-next', 'warm-retired', 'warm-claim'];

// Task identity uses the registered string byte for byte. Unlike slot equality,
// it must not fold case, punctuation, percent-encoding or whitespace.
export function warmTaskFingerprint(task, shapeKey) {
  if (typeof task !== 'string' || !task.length || !task.isWellFormed()) return null;
  return createHmac('sha256', shapeKey).update('apc.warm-task.v1\0').update(task, 'utf8').digest('hex');
}

// B3 rule set 4 (prototype; attack 3: C): the keyed commitment of where a landing's own write went (the "origin path
// ?names" of a POST). Only this digest is stored.
// Rule set 5 (WRF11: a real page's reports to its analytics services carry other parameter names on a first visit than on
// every later one, so a recording made on a first visit never matched again). `site` is the site of the route's START
// origin, at teaching and at replay alike (attack 6, 6.3). A place on that site is bound as in rule set 4: address, path
// and the names of its query parameters. A place on ANOTHER site is bound by its address and path only, under a label
// of its own, so no request to the route's own site can produce its digest. Values and bodies were never bound; the
// caller is told of every tolerated write either way. A place whose site cannot be read is bound with its names.
export function warmWriteCommitment(id, shapeKey, site = null) {
  if (typeof id !== 'string' || !id.length || !id.isWellFormed()) return null;
  const parts = typeof site === 'string' && site ? /^(\S+) (\S*) \?(.*)$/u.exec(id) : null;
  const other = parts ? siteOfAddress(parts[1]) : null;
  if (other !== null && other !== site) return createHmac('sha256', shapeKey).update('apc.warm-write-place.v1\0').update(`${parts[1]} ${parts[2]}`, 'utf8').digest('hex').slice(0, 16);
  return createHmac('sha256', shapeKey).update('apc.warm-write.v1\0').update(id, 'utf8').digest('hex').slice(0, 16);
}
export function warmSlotCommitment(value, shapeKey) {
  if (typeof value !== 'string' || !value.length || !value.isWellFormed()) return null;
  return createHmac('sha256', shapeKey).update('apc.warm-slot.v1\0').update(value, 'utf8').digest('hex');
}

// Rule set 8 (attack 9: no check compared the WORDS of a look a route replays, so a route sent its input although the
// page said something else than when it was recorded). The keyed commitment of what a look's reply said: the page
// content the look returned (a describe's model, a read's text, a find's hits and counts, an extract's items), every
// word, state and count in it, in order, under its own field names. Left out: what the engine adds around a reply (its
// timing, session, document counters, scan ids, view notes: a recorded reply carries them, a replayed one does not), and
// addresses (the page's is pinned by the route already; a link's destination may carry a visit's token, and the
// clicked link's own is committed by its entry). Only this digest is stored. Null when the look did not succeed, has no
// content of these kinds, or cannot be read whole: a route never sends an input after such a look.
const LOOK_SAYS = ['model', 'text', 'lines', 'items', 'records', 'hits', 'scope', 'found', 'matches', 'count', 'shown', 'complete', 'under'];
const LOOK_BODY = ['model', 'text', 'lines', 'items', 'records', 'hits'];
const LOOK_OUTSIDE = new Set(['schema', 'url', 'href', 'modelDigest', 'candidateOnly', 'readiness', 'waitedMs', 'timing', 'id', 'ref']);
function lookSaid(value, depth) {
  if (typeof value === 'string') { if (!value.isWellFormed()) throw new Error('look'); return value.normalize('NFKC').replace(/\s+/gu, ' ').trim(); }
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'number') { if (!Number.isFinite(value)) throw new Error('look'); return value; }
  if (typeof value !== 'object' || depth > 24) throw new Error('look');
  if (Array.isArray(value)) return value.map(entry => lookSaid(entry, depth + 1));
  return Object.keys(value).filter(key => !LOOK_OUTSIDE.has(key) && value[key] !== undefined).sort().map(key => [key, lookSaid(value[key], depth + 1)]);
}
export function warmLookCommitment(reply, shapeKey) {
  try {
    const whole = reply?.result && typeof reply.result === 'object' ? { ...reply, ...reply.result } : reply;
    if (!whole || typeof whole !== 'object' || Array.isArray(whole) || whole.ok !== true
      || !LOOK_BODY.some(key => whole[key] !== undefined && whole[key] !== null)) return null;
    const said = JSON.stringify(LOOK_SAYS.filter(key => whole[key] !== undefined).map(key => [key, lookSaid(whole[key], 0)]));
    if (said.length > 8_000_000) return null;
    return createHmac('sha256', shapeKey).update('apc.warm-look.v1\0').update(said, 'utf8').digest('hex').slice(0, 32);
  } catch { return null; }
}

// Rule set 10, attack 13 (13.1): what a FIND said, for every find a route compares: a kept one (rule set 8) and one the
// route sends itself (rule set 10). Everything of the page that the client prints for a find (renderFind) counts:
// whether and how often the words were found (found, matches), whether the whole page was read (complete), each hit's
// line, the lines around it and its frame (hits), how many hits the reply left out (omitted), the parts of the page that
// hold the words shut and the controls that show them (hidden), and that this look into shut parts was cut
// (hiddenTruncated); and what a find no route sends would add (within, region, candidates, coverage, near, frames).
// Left out: what depends on the view (onScreen: the owner brought the first hit into view, which a route's find never
// does; shown, covered, clipped, shownUnknown: show:true, which a route never sends) and what the engine adds (its
// envelope, waitedMs, and cut/framesUnread: how many frames its reader could not read, whose effect on the answer is
// `complete`). A reply with none of the added keys gives rule set 8's digest byte for byte (the same label, the same
// keys in the same order: a find reply carries no `shown` without show:true).
const FIND_SAYS = ['hits', 'scope', 'found', 'matches', 'count', 'complete', 'under', 'omitted', 'hidden', 'hiddenTruncated',
  'within', 'region', 'candidates', 'coverage', 'near', 'frames'];
export function warmFindCommitment(reply, shapeKey) {
  try {
    const whole = reply?.result && typeof reply.result === 'object' ? { ...reply, ...reply.result } : reply;
    if (!whole || typeof whole !== 'object' || Array.isArray(whole) || whole.ok !== true || !Array.isArray(whole.hits)) return null;
    const said = JSON.stringify(FIND_SAYS.filter(key => whole[key] !== undefined).map(key => [key, lookSaid(whole[key], 0)]));
    if (said.length > 8_000_000) return null;
    return createHmac('sha256', shapeKey).update('apc.warm-look.v1\0').update(said, 'utf8').digest('hex').slice(0, 32);
  } catch { return null; }
}
// Rule set 10, a placing look before a find: the keyed commitment of the placements stated on a find's page before it
// (the inView values of the looks since the entry navigation's reply, in order; the empty list when none placed), each
// value as a look's words are normalised. Only this digest is stored. Null when a value cannot be read whole.
export function warmFindView(placed, shapeKey) {
  try {
    if (!Array.isArray(placed) || placed.length > 256) return null;
    const said = JSON.stringify(placed.map(value => lookSaid(value, 0)));
    if (said.length > 1_000_000) return null;
    return createHmac('sha256', shapeKey).update('apc.warm-find-view.v1\0').update(said, 'utf8').digest('hex').slice(0, 32);
  } catch { return null; }
}
// The commitment of a look's reply by the op that looked: a find's as above, any other look's as rule set 8 has it.
export const warmSaidCommitment = (command, reply, shapeKey) => command?.op === 'find' ? warmFindCommitment(reply, shapeKey) : warmLookCommitment(reply, shapeKey);

// B2-1/R3: the keyed commitments of a recorded link click (its name, its exact destination, its previous and next
// link names on the page's look). Only these digests are stored; B2 adds no plain name anywhere.
// B3 search (prototype): the address a recorded site search landed on, and the words it typed, sealed under a key made
// from the store key and the exact (trimmed) task: only the same task opens it. Deterministic (no clock, no randomness).
const addressKey = (task, shapeKey) => createHmac('sha256', shapeKey).update('apc.warm-search-address.v1\0').update(task.trim(), 'utf8').digest();
export function warmSealAddress(payload, task, shapeKey) {
  try {
    if (typeof task !== 'string' || !task.trim() || typeof payload?.address !== 'string') return null;
    const text = JSON.stringify({ address: payload.address, slots: payload.slots ?? {} });
    if (text.length > 2600) return null;
    const key = addressKey(task, shapeKey);
    const iv = createHmac('sha256', key).update('iv\0').update(text, 'utf8').digest().subarray(0, 12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const body = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    return 'u1.' + Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64url');
  } catch { return null; }
}
export const warmSealedAddress = value => typeof value === 'string' && /^u1\.[A-Za-z0-9_-]{40,4000}$/u.test(value);
export function warmOpenAddress(sealed, task, shapeKey) {
  try {
    if (!warmSealedAddress(sealed) || typeof task !== 'string' || !task.trim()) return null;
    const raw = Buffer.from(sealed.slice(3), 'base64url');
    const decipher = createDecipheriv('aes-256-gcm', addressKey(task, shapeKey), raw.subarray(0, 12));
    decipher.setAuthTag(raw.subarray(12, 28));
    const value = JSON.parse(Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString('utf8'));
    if (typeof value?.address !== 'string' || !value.slots || typeof value.slots !== 'object' || Array.isArray(value.slots)
      || Object.values(value.slots).some(slot => typeof slot !== 'string')) return null;
    return { address: value.address, slots: { ...value.slots } };
  } catch { return null; }
}
export function warmLinkCommitment(part, value, shapeKey) {
  if (!['name', 'destination', 'previous', 'next'].includes(part) || typeof value !== 'string' || !value.isWellFormed()
    || part !== 'previous' && part !== 'next' && !value.length) return null;
  return createHmac('sha256', shapeKey).update(`apc.warm-link.v1\0${part}\0`).update(value, 'utf8').digest('hex');
}
// R2: the site principal the owner reads (the chosen site account for the origin and a signed-in bit read from the
// page), as one opaque string. It is only ever stored as warmPrincipalCommitment's digest.
export function warmSitePrincipal({ account = null, signedIn = false } = {}) {
  return JSON.stringify(['apc.warm-site-principal.v1', typeof account === 'string' && account.length ? account : null, signedIn === true]);
}

// Only a trusted owner can supply this opaque identity of the active site
// account. The installed Chrome lane currently supplies none.
export function warmPrincipalCommitment(principal, shapeKey) {
  if (typeof principal !== 'string' || !principal.length || principal.length > 4096 || !principal.isWellFormed()) return null;
  return createHmac('sha256', shapeKey).update('apc.warm-site-principal.v1\0').update(principal, 'utf8').digest('hex');
}

function startHash(address, shapeKey, full) {
  try {
    const url = new URL(address);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return null;
    const [label, value] = full ? ['apc.warm-landing.v1\0', url.href] : ['apc.warm-start.v2\0', url.origin + url.pathname];
    return createHmac('sha256', shapeKey).update(label).update(value).digest('hex');
  } catch { return null; }
}
// Release A groups first landings by origin and pathname. Admission also
// pins their complete URL so a different query or fragment cannot select it.
export const warmStartKey = (address, key) => startHash(address, key, false);
export const warmLandingKey = (address, key) => startHash(address, key, true);

// A designated knowledge directory may carry the same label under several
// browser state roots. Bind eligibility to the actual private profile too.
// Its path and inode never leave this process or get written into sidecars.
export async function warmProfileKey(shapeKey, profileRoot) {
  const info = await fs.lstat(profileRoot, { bigint: true });
  if (!info.isDirectory()) throw new Error('warm_profile_directory');
  return createHmac('sha256', shapeKey).update(JSON.stringify([
    'warm-profile.v1', path.resolve(profileRoot), String(info.dev), String(info.ino), String(info.birthtimeNs),
  ])).digest();
}

const sidecar = (record, suffix) => path.join(path.dirname(record.location), `${record.recipe.id}.${suffix}`);
const signature = (seal, blocked, key) => createHmac('sha256', key)
  .update(JSON.stringify(['warm-route.v1', seal, blocked])).digest('hex');
export const warmEvidence = (seal, blocked, key) => ({ seal, blocked, signature: signature(seal, blocked, key) });
function validTaskBinding(recipe, fingerprint, startKey, slots) {
  if (typeof fingerprint !== 'string' || !/^[0-9a-f]{64}$/u.test(fingerprint)
    || typeof startKey !== 'string' || !/^[0-9a-f]{64}$/u.test(startKey)
    || !slots || typeof slots !== 'object' || Array.isArray(slots)) return false;
  return Object.entries(slots).every(([name, digest]) => recipe.slots.some(slot => slot.name === name
    && !slot.source && slot.kind === 'identity') && typeof digest === 'string' && /^~[0-9a-f]{16}$/u.test(digest));
}

const fullHash = value => typeof value === 'string' && /^[a-f0-9]{64}$/u.test(value);
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
function validSpans(recipe, spans) {
  return spans === null || object(spans) && Object.entries(spans).every(([name, span]) =>
    recipe.slots.some(slot => slot.name === name && slot.kind === 'identity' && !slot.source)
    && object(span) && Object.keys(span).length === 3 && fullHash(span.commitment)
    && Number.isSafeInteger(span.start) && Number.isSafeInteger(span.end)
    && span.start >= 0 && span.end > span.start && span.end <= 32768 && span.end - span.start <= 256);
}
// A navigate step's entry is one digest (release B); a link click's (B2-1) is the four commitments, and at most four
// link clicks carry one (a route opens at most four links).
const LINK_PARTS = ['name', 'destination', 'previous', 'next'];
const linkEntryValid = value => object(value) && Object.keys(value).length === 4 && LINK_PARTS.every(part => fullHash(value[part]));
function validNames(recipe, names) {
  return object(names) && Object.entries(names).filter(([ordinal]) => recipe.steps[Number(ordinal) - 1]?.op === 'clickPhrase').length <= 4
    && Object.entries(names).filter(([ordinal]) => recipe.steps[Number(ordinal) - 1]?.op === 'search').length <= 2
    && Object.entries(names).every(([ordinal, digest]) =>
    String(Number(ordinal)) === ordinal && Number.isSafeInteger(Number(ordinal))
    && (recipe.steps[Number(ordinal) - 1]?.op === 'navigate' && fullHash(digest)
      || recipe.steps[Number(ordinal) - 1]?.op === 'search' && warmSealedAddress(digest)
      || recipe.steps[Number(ordinal) - 1]?.op === 'clickPhrase' && linkEntryValid(digest)));
}
const signedNames = names => Object.entries(names).map(([k, value]) => [k, typeof value === 'string' ? value : LINK_PARTS.map(part => value[part])]).sort();
// B3 rule set 3 (attack 2: B, C, base finding 7): a recording taught under rule set 3 says so, and carries, for each step
// a route may send as an input, [the number of its landing page's own writes that were seen (0 to 32), 1 when it landed
// by one document request or 0 in the same document]. Both are signed (label warm-route.v5). A recording without them
// was taught under an earlier rule set; an engine never replays a recording under another rule set than its own.
const validLanding = (recipe, landing) => object(landing) && Object.entries(landing).every(([ordinal, value]) =>
  String(Number(ordinal)) === ordinal && Number.isSafeInteger(Number(ordinal)) && Number(ordinal) >= 1 && Number(ordinal) <= recipe.steps.length
  && Array.isArray(value) && value.length === 2 && Array.isArray(value[0]) && value[0].length <= 32
  && value[0].every(id => typeof id === 'string' && /^[0-9a-f]{16}$/u.test(id)) && value[0].every((id, i) => i === 0 || value[0][i - 1] <= id)
  && (value[1] === 1 || value[1] === 0 && value[0].length === 0));
const signedLanding = landing => Object.entries(landing).map(([k, value]) => [k, value[1], ...value[0]]).sort();
// Rule set 8: a recording says so (rules 6, label warm-route.v8) and carries, for each look a route replays before an
// input, the keyed commitment of what that look said (warmLookCommitment), at its step number. Signed with the rest.
const LOOK_OPS = ['describe', 'read', 'find', 'extract'];
const validLooks = (recipe, looks) => object(looks) && Object.keys(looks).length <= 32 && Object.entries(looks).every(([ordinal, said]) =>
  String(Number(ordinal)) === ordinal && Number.isSafeInteger(Number(ordinal)) && LOOK_OPS.includes(recipe.steps[Number(ordinal) - 1]?.op)
  && typeof said === 'string' && /^[0-9a-f]{32}$/u.test(said));
const signedLooks = looks => Object.entries(looks).sort();
// Rule set 10: a find of the recording's own before its first input, whose words are a literal span of the task (a gap in
// the recipe: the recipe keeps no find words), carries at its step number WHERE in the task its words are (start, end, and
// the keyed commitment of those words, as a slot span is kept; never the words) and the keyed commitment of what its reply
// said (warmFindCommitment), with `around` when the find gave one. At most four. (Attack 13, 13.2: a route sends that
// find with show:false, so it never scrolls or sends input; a recorded find that asked for show:true is not taught.) A route sends that find itself with the
// words cut from the visit's task and compares its reply before any input. Signed under its own label (warm-route.v10),
// beside the rest: an engine that does not know the field verifies the signature without it, fails, and reads the whole
// evidence as invalid (it offers nothing from that recording). A recording with no such find is signed and written exactly
// as under rule set 8.
// (attack 13c, 13c.2) and its page's age when it was sent (age: ms from the entry navigation's reply, a multiple of 250,
// at most 20 s): a route sends it no earlier in its own page's life. A find entry without one (taught before) is invalid.
// (placing look, CAPTURE-F12-ARXIV) and the keyed commitment of the placements stated on its page before it (view,
// warmFindView): a route sends it only when this visit's placements commit equal. A find entry without one is invalid.
const FIND_KEYS = ['start', 'end', 'commitment', 'said', 'age', 'view'];
const validFind = value => object(value) && Object.keys(value).every(key => FIND_KEYS.includes(key) || key === 'around')
  && FIND_KEYS.every(key => Object.hasOwn(value, key)) && Number.isSafeInteger(value.start) && Number.isSafeInteger(value.end)
  && value.start >= 0 && value.end > value.start && value.end <= 32768 && value.end - value.start <= 256
  && fullHash(value.commitment) && typeof value.said === 'string' && /^[0-9a-f]{32}$/u.test(value.said)
  && Number.isSafeInteger(value.age) && value.age >= 0 && value.age <= 20_000 && value.age % 250 === 0
  && typeof value.view === 'string' && /^[0-9a-f]{32}$/u.test(value.view)
  && (value.around === undefined || Number.isSafeInteger(value.around) && value.around >= 0 && value.around <= 2000);
export const warmFindStep = step => object(step) && step.gap === 'find_sensitive' && Object.keys(step).length === 1;
const validFinds = (recipe, finds) => object(finds) && Object.keys(finds).length >= 1 && Object.keys(finds).length <= 4
  && Object.entries(finds).every(([ordinal, value]) => String(Number(ordinal)) === ordinal && Number.isSafeInteger(Number(ordinal))
    && warmFindStep(recipe.steps[Number(ordinal) - 1]) && validFind(value));
// B16 (prototype, family 20; attack 15, hole 1): the looks whose recorded rows may have moved the view (src/apc-recipe.mjs
// mayMoveView), by step number, ascending. A route sends none of them after its first input (warmPlan). Signed under its
// own label (warm-route.v16) beside the rest. Written only when one of them comes after the route's first input; a
// recording without the list sends its looks as before.
const validMoves = (recipe, moves) => Array.isArray(moves) && moves.length >= 1 && moves.length <= recipe.steps.length && moves.every((k, i) =>
  Number.isSafeInteger(k) && k >= 1 && k <= recipe.steps.length && (i === 0 || moves[i - 1] < k));
const signedFinds = finds => Object.entries(finds).map(([k, value]) => [k, value.start, value.end, value.commitment, value.said, value.around ?? null, value.age, value.view]).sort();
const teachingSignature = (seal, blocked, binding, key) => createHmac('sha256', key)
  .update(JSON.stringify([...(binding.rules === 6 && binding.moves !== undefined ? ['warm-route.v16', binding.principalCommitment ?? null, signedLanding(binding.landing),
      signedLooks(binding.looks), binding.finds !== undefined ? signedFinds(binding.finds) : null, [...binding.moves]]
      : binding.rules === 6 && binding.finds !== undefined ? ['warm-route.v10', binding.principalCommitment ?? null, signedLanding(binding.landing), signedLooks(binding.looks), signedFinds(binding.finds)]
      : binding.rules === 6 ? ['warm-route.v8', binding.principalCommitment ?? null, signedLanding(binding.landing), signedLooks(binding.looks)]
      : binding.principalCommitment === undefined ? ['warm-route.v3'] : ['warm-route.v4', binding.principalCommitment]),
    seal, blocked, binding.startKey, binding.landingKey, binding.taskFingerprint,
    Object.entries(binding.recordedSlots).sort(), binding.slotSpans && Object.entries(binding.slotSpans).sort()
      .map(([name, span]) => [name, span.start, span.end, span.commitment]), signedNames(binding.linkNames)])).digest('hex');

// The older explicit store accepts some directory aliases. An automatic route
// needs the actual leaf under the supplied label, including on a state root
// without a designated-knowledge guard.
export async function warmDirectories(record, mayCreate = false) {
  const entry = path.dirname(record.location), store = path.dirname(entry), scope = path.dirname(store);
  for (const location of [scope, store, entry]) {
    let info;
    try { info = await fs.lstat(location); }
    catch (error) { if (mayCreate && error.code === 'ENOENT') return; throw error; }
    if (!info.isDirectory()) throw new Error('warm_store_directory');
  }
}

async function hasClaim(record) {
  try { await fs.lstat(sidecar(record, 'warm-claim')); return true; }
  catch (error) { if (error.code === 'ENOENT') return false; throw error; }
}

// Keep one bit of evidence per step. A count, URL or unrecognised property
// from a caller can never be copied into custody.
export function blockedTeacherSteps(recipe, counts) {
  if (!counts || typeof counts !== 'object' || Array.isArray(counts)) return null;
  const blocked = [];
  for (const [ordinal, count] of Object.entries(counts)) {
    const k = Number(ordinal);
    if (!Number.isSafeInteger(k) || String(k) !== ordinal || k < 1 || k > recipe.steps.length
      || !Number.isSafeInteger(count) || count < 0) return null;
    if (count > 0) blocked.push(k);
  }
  return blocked.sort((a, b) => a - b);
}

// Release A v1.5 beside release B's C5 (stack 0.10.15): a recording made with no task stated is keyed by its
// first-landed start and the profile alone, so the newest replaces the older one. Its evidence signs that start
// under its own label; it carries no task, so it is never a route candidate.
const startSignature = (seal, blocked, startKey, key) => createHmac('sha256', key)
  .update(JSON.stringify(['warm-start.v1', seal, blocked, startKey])).digest('hex');

// THE SIDECAR (a reviewer's rollback rule, 1 Dec 18:05Z): release A's own fields, `seal`, `blocked` and `signature`, are
// exactly what release A writes (its `warm-route.v1` signature over seal and blocked), so v0.10.14.2-sealed reads a
// sidecar B wrote as its own. Release B's additions sit beside them under a signature of their own, `routeSignature`:
// a task's six (taskFingerprint, startKey, landingKey, slotSpans, recordedSlots, linkNames; plus principalCommitment
// only where the owner supplies a site principal), or, with no task stated, the start alone.
export function makeWarmEvidence(record, blocked, key, binding = null) {
  const seal = warmSeal(record);
  const data = warmEvidence(seal, blocked, key);
  if (binding && !binding.taskFingerprint) {
    if (!fullHash(binding.startKey)) return false;
    return { ...data, startKey: binding.startKey, routeSignature: startSignature(seal, blocked, binding.startKey, key) };
  }
  if (binding) {
    const { taskFingerprint, startKey, recordedSlots } = binding;
    if (binding.principalCommitment !== undefined && !fullHash(binding.principalCommitment)) return false;
    if (!validTaskBinding(record.recipe, taskFingerprint, startKey, recordedSlots)) return false;
    if (!(fullHash(binding.landingKey) || binding.landingKey === null && binding.slotSpans === null)
      || !validSpans(record.recipe, binding.slotSpans) || !validNames(record.recipe, binding.linkNames)) return false;
    if (binding.rules !== undefined && !(binding.rules === 6 && validLanding(record.recipe, binding.landing) && validLooks(record.recipe, binding.looks))) return false;
    if (binding.finds !== undefined && !(binding.rules === 6 && validFinds(record.recipe, binding.finds))) return false;
    if (binding.moves !== undefined && !(binding.rules === 6 && validMoves(record.recipe, binding.moves))) return false;
    return { ...data, taskFingerprint, startKey, landingKey: binding.landingKey, slotSpans: binding.slotSpans, recordedSlots, linkNames: binding.linkNames,
      ...(binding.principalCommitment === undefined ? {} : { principalCommitment: binding.principalCommitment }),
      ...(binding.rules === 6 ? { rules: 6, landing: binding.landing, looks: binding.looks } : {}),
      ...(binding.finds !== undefined ? { finds: binding.finds } : {}),
      ...(binding.moves !== undefined ? { moves: binding.moves } : {}),
      routeSignature: teachingSignature(seal, blocked, binding, key) };
  }
  return data;
}

export async function writeWarmEvidence(record, blocked, key, guard, binding = null) {
  const data = makeWarmEvidence(record, blocked, key, binding);
  if (!data) return false;
  await warmDirectories(record);
  if (await hasClaim(record)) return false; // orphaned and retired claims stay closed
  const filename = sidecar(record, 'warm.json');
  guard?.(path.dirname(filename));
  // Publication is single-use. A crash before all bytes reach disk leaves
  // malformed evidence, which is ineligible and cannot be re-certified.
  let file;
  try { file = await fs.open(filename, 'wx', 0o600); }
  catch (error) { if (error.code === 'EEXIST') return false; throw error; }
  try { await file.writeFile(JSON.stringify(data)); }
  finally { await file.close(); }
  return true;
}

export async function readWarmEvidence(record, key, { includeClaimed = false, unnamedStart = false } = {}) {
  if (record.automatic !== true) return null;
  await warmDirectories(record);
  if (!includeClaimed && await hasClaim(record)) return null;
  const filename = sidecar(record, 'warm.json');
  try {
    const stat = await fs.lstat(filename);
    // Up to sixteen exact slot commitments and thirty-two link commitments.
    if (!stat.isFile() || stat.size > 8192) return null;
    const { seal, blocked, signature: stored, routeSignature, taskFingerprint, startKey, landingKey, recordedSlots, slotSpans, linkNames, principalCommitment, rules, landing, looks, finds, moves } = JSON.parse(await fs.readFile(filename, 'utf8'));
    if (seal !== warmSeal(record) || !Array.isArray(blocked) || blocked.length > record.recipe.steps.length
      || blocked.some((k, i) => !Number.isSafeInteger(k) || k < 1 || k > record.recipe.steps.length || i > 0 && k <= blocked[i - 1])) return null;
    // Release A's own part, signed exactly as release A signs it, always.
    if (stored !== signature(seal, blocked, key)) return null;
    const evidence = { seal, anySiteWrites: Object.fromEntries(blocked.map(k => [k, 1])) };
    const additions = [taskFingerprint, startKey, landingKey, recordedSlots, slotSpans, linkNames, principalCommitment, rules, landing, looks, finds, moves];
    // Release A's plain sidecar: no addition, no route signature.
    if (routeSignature === undefined) return additions.every(value => value === undefined) ? evidence : null;
    if (principalCommitment !== undefined && !fullHash(principalCommitment)) return null;
    if (taskFingerprint === undefined) {
      // No task stated: the start alone. Only the store's replacement asks for it.
      if ([landingKey, recordedSlots, slotSpans, linkNames, principalCommitment, rules, landing, looks, finds, moves].some(value => value !== undefined)
        || !fullHash(startKey) || routeSignature !== startSignature(seal, blocked, startKey, key)) return null;
      return unnamedStart ? { ...evidence, unnamedStartKey: startKey } : evidence;
    }
    if (!validTaskBinding(record.recipe, taskFingerprint, startKey, recordedSlots)) return null;
    if (rules === undefined ? landing !== undefined || looks !== undefined : !(rules === 6 && validLanding(record.recipe, landing) && validLooks(record.recipe, looks))) return null;
    if (finds !== undefined && !(rules === 6 && validFinds(record.recipe, finds))) return null;
    if (moves !== undefined && !(rules === 6 && validMoves(record.recipe, moves))) return null;
    if (!(fullHash(landingKey) || landingKey === null && slotSpans === null) || !validSpans(record.recipe, slotSpans) || !validNames(record.recipe, linkNames)
      || routeSignature !== teachingSignature(seal, blocked, { startKey, landingKey, taskFingerprint, recordedSlots, slotSpans, linkNames, principalCommitment, rules, landing, looks, finds, moves }, key)) return null;
    if (slotSpans !== null) Object.assign(evidence, { landingKey, slotSpans, linkNames });
    if (rules === 6) Object.assign(evidence, { rules: 6, landing, looks });
    if (finds !== undefined && slotSpans !== null) evidence.finds = finds;
    if (moves !== undefined) evidence.moves = moves;
    if (principalCommitment !== undefined) evidence.principalCommitment = principalCommitment;
    // A slot must still be present in the companion file that was published
    // with this seal. Unknown, changed and missing operands cannot be bound.
    let liveSlots = {};
    if (Object.keys(recordedSlots).length) {
      const slotsPath = sidecar(record, 'slots.json');
      try {
        const info = await fs.lstat(slotsPath);
        if (info.isFile() && info.size <= 2048) {
          const companion = JSON.parse(await fs.readFile(slotsPath, 'utf8'));
          if (companion?.schema === 'apc-recipe-recorded-slots.v1') liveSlots = companion.digests ?? {};
        }
      } catch (error) { if (error.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error; }
    }
    return { ...evidence, taskFingerprint, startKey, recordedSlots: Object.fromEntries(Object.entries(recordedSlots)
      .filter(([name, value]) => Object.hasOwn(liveSlots, name) && liveSlots[name] === value)) };
  } catch (error) { if (error.code === 'ENOENT' || error instanceof SyntaxError) return null; throw error; }
}

// The single writer per live label also has an exclusive filesystem claim
// across store instances/processes. It is never reclaimed by age or PID.
export async function takeWarmClaim(record, guard) {
  await warmDirectories(record);
  const filename = sidecar(record, 'warm-claim'), target = path.dirname(filename);
  guard?.(target);
  const claim = randomUUID();
  let file;
  try { file = await fs.open(filename, 'wx', 0o600); }
  catch (error) { if (error.code === 'EEXIST') return null; throw error; }
  // Leave even an empty or partial marker in place on any failure.
  try { await file.writeFile(claim); await file.sync(); }
  finally { await file.close(); }
  if (process.platform !== 'win32') {
    const parent = await fs.open(target, 'r');
    try { await parent.sync(); } finally { await parent.close(); }
  }
  return claim;
}

export async function matchesWarmClaim(record, claim) {
  await warmDirectories(record);
  if (typeof claim !== 'string' || !/^[a-f0-9-]{36}$/u.test(claim)) return false;
  const filename = sidecar(record, 'warm-claim');
  const info = await fs.lstat(filename);
  return info.isFile() && info.size === 36 && await fs.readFile(filename, 'utf8') === claim;
}

export async function releaseWarmClaim(record, claim, guard) {
  if (!await matchesWarmClaim(record, claim)) return false;
  const filename = sidecar(record, 'warm-claim');
  guard?.(path.dirname(filename));
  await fs.unlink(filename);
  return true;
}
