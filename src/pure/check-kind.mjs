// CAPTCHAKIND1112 K1 (Revision 2, builder a reviewer, 12 Dec 2026): the ONE pure check-kind verdict module.
//
// Every check consumer reads the verdict produced here:
//   { key, kind, certainty, by, vendor, where: { frameLineage, origin, box }, container, pairedWith }
//
// Contract (DESIGN.md Revision 2 + qa/captchakind1112/ROWS.md):
//  - `kind`: 'tick' | 'grid' | 'slide' | 'hold' | 'typed' | 'wait' | 'unknown'
//  - `certainty`: 'certain' | 'agreed' | 'structure' | 'unknown'
//  - `by`: 'address' | 'address_structure' | 'structure_appearance' | 'structure' | 'conflict' | 'withdrawn' | 'expired' | 'none'
//  - Evidence hierarchy (strongest first):
//      1. Committed frame address on the frozen vendor table (src/pure/captcha-widget.mjs), NEVER the `src` attribute.
//         Hidden frame (`shown !== true`) or badge (`kinds: []`) -> null (no check).
//         Single-kind set -> `certain` (unless `source === 'static'`, which caps below `certain`).
//         Multi-kind set -> if structure inside that frame measures ONE kind in the set -> `certain` (Revision 2 / K-A);
//         else if nothing measured after settle -> `unknown`.
//      2. Structure (deterministic, no vendor address):
//         - Claims that share an element or whose boxes hold/overlap each other are joined BEFORE the rule runs:
//           two distinct kinds on one element -> `unknown` with NO model called (K1.4 twin).
//         - Exactly one structural kind:
//           * Appearance withdraws a claim when it confidently disagrees (`APPEARANCE_MODE = 'withdraw_only'` in K1,
//             specifically the K3-measured veto: a `typed` claim whose picture scores `tick >= 0.3` is withdrawn to
//             `unknown`).
//           * If appearance explicitly confirms (when a confirmer is active, e.g. future K3 or unit test) -> `agreed`.
//           * If appearance is silent, unsure, missing, timed out (> 300 ms), or threw -> `structure`.
//      3. Words may only raise "is a check here?"; they NEVER decide a kind (no structural kind -> `unknown`).
//  - Static HTML (`source: 'static'`): may say less than live Chrome, NEVER more, NEVER `certain` (Z13 / K1.17).
//  - `wait` has a deadline (`waitDeadlineAtMs`, default 15 s); past it -> `unknown` (Z12 / K1.18).
//  - `pairedWith`: a check that escalates (tick -> grid, wait -> tick) carries the paired box's `key` and inherits its
//    `container`, keeping one logical check (Z10 / K1.14).
//  - Action licence (`mayActOnCheck`): the engine acts autonomously ONLY on `certain` (or today's bounded label-based
//    tick reach, never widened); `agreed` licenses non-destructive uses (tool order, typed form, describe) and journals
//    "would have clicked"; `unknown` means no engine click ON THAT CHECK and no solver call for it (K1.6 / Revision 2).

import { captchaWidgetRole } from './captcha-widget.mjs';

export const CHECK_KINDS = Object.freeze(['tick', 'grid', 'slide', 'hold', 'typed', 'wait', 'unknown']);
export const CERTAINTIES = Object.freeze(['certain', 'agreed', 'structure', 'unknown']);
export const APPEARANCE_TIMEOUT_MS = 300;
export const WAIT_DEFAULT_DEADLINE_MS = 15_000;
// K3 measurement (REAL-STILLS-REPORT.md + ADVISOR-READ.md): withdraw-only; one veto supported: a `typed` claim whose
// picture scores `tick >= 0.3` is withdrawn (37/37 real tick boxes withdrawn with 0.11 margin above hCaptcha's 0.410).
export const TYPED_TICK_VETO_LINE = 0.3;
export const APPEARANCE_MODE = 'withdraw_only';

const VALID_KINDS = new Set(CHECK_KINDS);
const VALID_NON_UNKNOWN = new Set(['tick', 'grid', 'slide', 'hold', 'typed', 'wait']);

const frozen = value => Object.freeze(value);

function cleanBox(box) {
  if (!box || typeof box !== 'object') return null;
  const { x, y, width, height } = box;
  if (![x, y, width, height].every(n => typeof n === 'number' && Number.isFinite(n))) return null;
  if (width <= 0 || height <= 0) return null;
  return frozen({ x, y, width, height });
}

function cleanWhere(where) {
  const lineage = typeof where?.frameLineage === 'string' ? where.frameLineage : '';
  const origin = typeof where?.origin === 'string' ? where.origin : '';
  const box = cleanBox(where?.box);
  return frozen({ frameLineage: lineage, origin, box });
}

function boxContainsOrStronglyOverlaps(a, b) {
  if (!a || !b) return false;
  const aInB = a.x >= b.x - 2 && a.y >= b.y - 2 && a.x + a.width <= b.x + b.width + 2 && a.y + a.height <= b.y + b.height + 2;
  const bInA = b.x >= a.x - 2 && b.y >= a.y - 2 && b.x + b.width <= a.x + a.width + 2 && b.y + b.height <= a.y + a.height + 2;
  if (aInB || bInA) return true;
  const ix = Math.max(0, Math.min(a.x + a.width, b.x + b.width) - Math.max(a.x, b.x));
  const iy = Math.max(0, Math.min(a.y + a.height, b.y + b.height) - Math.max(a.y, b.y));
  const inter = ix * iy;
  if (inter <= 0) return false;
  const minArea = Math.min(a.width * a.height, b.width * b.height);
  return minArea > 0 && inter / minArea >= 0.5;
}

/**
 * Pure structural kind inference from measured region primitives (no words!).
 * Returns an array of distinct non-unknown structural kinds measured on the evidence.
 */
export function structuralKindsFromEvidence(structure = null) {
  if (!structure || typeof structure !== 'object') return [];
  const kinds = new Set();
  if (Array.isArray(structure.kinds)) {
    for (const k of structure.kinds) if (VALID_NON_UNKNOWN.has(k)) kinds.add(k);
  }
  if (VALID_NON_UNKNOWN.has(structure.kind)) kinds.add(structure.kind);
  if (structure.hasCheckbox === true) kinds.add('tick');
  if (Number.isFinite(structure.cells) && structure.cells >= 4) kinds.add('grid');
  if (structure.hasSlider === true || structure.hasDragTask === true) kinds.add('slide');
  if (structure.hasHoldControl === true) kinds.add('hold');
  if (structure.hasTypedShape === true) kinds.add('typed');
  if (structure.hasWaitIndicator === true) kinds.add('wait');
  return [...kinds];
}

/**
 * Evaluate appearance input against a structural kind.
 * `appearance`:
 *  - null / undefined / `{ status: 'silent' | 'timeout' | 'error' | 'unavailable' }` -> `{ action: 'silent' }`
 *  - `{ scores: { tick, grid, slide, hold, typed, wait, none }, vetoLine? }` (CLIP raw scores, withdraw-only by default):
 *      if `claimKind === 'typed'` and `scores.tick >= vetoLine` -> `{ action: 'withdraw', seen: 'tick' }`
 *  - `{ kind, confident: true, mode?: 'withdraw_only' | 'confirm_and_withdraw' }`:
 *      if `kind !== claimKind` -> `{ action: 'withdraw', seen: kind }`
 *      if `kind === claimKind` and `mode === 'confirm_and_withdraw'` -> `{ action: 'agree' }`
 *      else -> `{ action: 'silent' }` (withdraw-only never upgrades to `agreed`!).
 */
export function evaluateAppearance(claimKind, appearance = null) {
  if (!appearance || typeof appearance !== 'object') return { action: 'silent' };
  if (['silent', 'timeout', 'error', 'unavailable'].includes(appearance.status)) return { action: 'silent' };

  const mode = appearance.mode === 'confirm_and_withdraw' ? 'confirm_and_withdraw' : APPEARANCE_MODE;
  if (appearance.scores && typeof appearance.scores === 'object') {
    const vetoLine = typeof appearance.vetoLine === 'number' && Number.isFinite(appearance.vetoLine)
      ? appearance.vetoLine : TYPED_TICK_VETO_LINE;
    const tickScore = Number(appearance.scores.tick);
    if (claimKind === 'typed' && Number.isFinite(tickScore) && tickScore >= vetoLine) {
      return { action: 'withdraw', seen: 'tick' };
    }
    if (mode === 'confirm_and_withdraw' && appearance.confident === true && VALID_NON_UNKNOWN.has(appearance.kind)) {
      return appearance.kind === claimKind ? { action: 'agree' } : { action: 'withdraw', seen: appearance.kind };
    }
    return { action: 'silent' };
  }

  if (appearance.confident === true && VALID_KINDS.has(appearance.kind)) {
    if (appearance.kind !== claimKind) return { action: 'withdraw', seen: appearance.kind };
    if (mode === 'confirm_and_withdraw') return { action: 'agree' };
  }
  return { action: 'silent' };
}

/**
 * Decide the verdict for ONE candidate check.
 * Returns `null` when the evidence represents NO check (hidden frame, invisible-size badge, negative page with no
 * address, no structural kind, and no word signal).
 * Returns a frozen verdict `{ key, kind, certainty, by, vendor, where, container, pairedWith }`.
 */
export function decideCheckKind(evidence = {}, { nowMs = Date.now() } = {}) {
  if (!evidence || typeof evidence !== 'object') return null;

  const isStatic = evidence.source === 'static';
  const where = cleanWhere(evidence.where);
  const key = typeof evidence.key === 'string' && evidence.key
    ? evidence.key
    : `${where.frameLineage || 'main'}|${where.origin || ''}|${evidence.elementId ?? 'el'}`;
  const container = typeof evidence.container === 'string' && evidence.container ? evidence.container : null;
  const pairedWith = typeof evidence.pairedWith === 'string' && evidence.pairedWith ? evidence.pairedWith : null;
  const shown = evidence.shown !== false;
  const covered = evidence.covered === true;
  const waitExpired = evidence.waitDeadlineAtMs !== undefined && Number.isFinite(evidence.waitDeadlineAtMs)
    && nowMs >= evidence.waitDeadlineAtMs;

  // Rule 1: committed frame URL on the frozen vendor table (NEVER the `src` attribute!).
  // For static HTML (`isStatic`), there is no committed browser frame document, so committedAddress is ignored / never `certain`.
  const committedUrl = !isStatic && typeof evidence.committedUrl === 'string' ? evidence.committedUrl : null;
  const box = where.box;
  const roleInfo = committedUrl ? captchaWidgetRole(committedUrl, { width: box?.width ?? null, height: box?.height ?? null }) : null;

  if (roleInfo !== null) {
    // Hidden vendor frame or invisible-size badge -> NO check (K1.12 / Z4 / Z5).
    if (!shown || roleInfo.badge === true || roleInfo.kinds.length === 0) return null;
    const measured = structuralKindsFromEvidence(evidence.structure);
    let chosenKind = null;
    let by = 'address';

    if (roleInfo.kinds.length === 1) {
      chosenKind = roleInfo.kinds[0];
      by = 'address';
    } else {
      // Multi-kind vendor frame (e.g. hCaptcha challenge ['grid', 'slide'], Turnstile ['wait', 'tick']):
      // Revision 2 (K-A): structure picks inside the vendor's set -> still `certain`!
      const inSet = measured.filter(k => roleInfo.kinds.includes(k));
      if (inSet.length === 1) {
        chosenKind = inSet[0];
        by = 'address_structure';
      } else {
        // Multi-kind set with nothing measured (or ambiguous) after settle -> `unknown`!
        return frozen({
          key, kind: 'unknown', certainty: 'unknown', by: inSet.length > 1 ? 'conflict' : 'none',
          vendor: roleInfo.vendor, where, container, pairedWith,
        });
      }
    }

    if (chosenKind === 'wait' && waitExpired) {
      return frozen({ key, kind: 'unknown', certainty: 'unknown', by: 'expired', vendor: roleInfo.vendor, where, container, pairedWith });
    }
    // A covered vendor box is still identified as that kind, or downgraded? Revision 1: "`certain` only when the set
    // has one kind AND the frame is showing (in view, real size, not covered)". Covered -> cannot be `certain`!
    const certainty = covered ? 'structure' : 'certain';
    return frozen({ key, kind: chosenKind, certainty, by, vendor: roleInfo.vendor, where, container, pairedWith });
  }

  // Hidden non-vendor element -> no check.
  if (!shown) return null;

  // Rule 2: structural evidence (no committed vendor address).
  const structural = structuralKindsFromEvidence(evidence.structure);

  // Conflict: two distinct structural kinds on the same element -> `unknown` with NO model called (K1.4 twin).
  if (structural.length > 1) {
    return frozen({ key, kind: 'unknown', certainty: 'unknown', by: 'conflict', vendor: null, where, container, pairedWith });
  }

  if (structural.length === 1) {
    const kind = structural[0];
    if (kind === 'wait' && waitExpired) {
      return frozen({ key, kind: 'unknown', certainty: 'unknown', by: 'expired', vendor: null, where, container, pairedWith });
    }
    // Static HTML may never return `certain` and does not run live appearance unless explicitly provided; caps at `structure`.
    const app = isStatic ? { action: 'silent' } : evaluateAppearance(kind, evidence.appearance);
    if (app.action === 'withdraw') {
      return frozen({ key, kind: 'unknown', certainty: 'unknown', by: 'withdrawn', vendor: null, where, container, pairedWith });
    }
    if (app.action === 'agree') {
      return frozen({ key, kind, certainty: 'agreed', by: 'structure_appearance', vendor: null, where, container, pairedWith });
    }
    return frozen({ key, kind, certainty: 'structure', by: 'structure', vendor: null, where, container, pairedWith });
  }

  // Rule 3: words alone may raise the question ("is a check here?") -> `unknown`, NEVER a concrete kind!
  // If not even words raised a question, return null (negative page: no check — K1.3 / Z3).
  if (evidence.wordsRaisedQuestion === true) {
    return frozen({ key, kind: 'unknown', certainty: 'unknown', by: 'none', vendor: null, where, container, pairedWith });
  }
  return null;
}

/**
 * Resolve a list of candidate check evidences on one document:
 *  1. Joins claims that share the same `elementId` (in the same frame) OR whose boxes hold/strongly overlap each other
 *     BEFORE running `decideCheckKind` (so a structural typed claim overlapping a tick box becomes `conflict` ->
 *     `unknown` with NO model called — K1.4 twin).
 *  2. Runs `decideCheckKind` on each joined candidate, dropping nulls (hidden frames, badges, negatives).
 *  3. Pairs escalating checks (`pairedWith`, K1.14 / Z10): a `grid` / `slide` challenge check with no container of its
 *     own is paired to a `tick` check of the same vendor (matching `activeBoxKey` or `container` when multiple boxes
 *     exist, or the single `tick` box when only one exists), inheriting its `container`.
 */
export function resolveChecks(evidences = [], { nowMs = Date.now(), activeBoxKey = null } = {}) {
  const list = Array.isArray(evidences) ? evidences.filter(e => e && typeof e === 'object') : [];
  if (list.length === 0) return frozen([]);

  // Step 1: join claims sharing an element or overlapping boxes within the same frame (or same page for cross-element claims).
  const groups = [];
  for (const item of list) {
    const itemBox = cleanBox(item.where?.box);
    const itemLineage = item.where?.frameLineage ?? '';
    const match = groups.find(g => {
      if (item.elementId && g.elementId && item.elementId === g.elementId && itemLineage === (g.where?.frameLineage ?? '')) return true;
      // Do NOT merge two separate vendor-committed frames that sit apart; DO merge a structural claim whose box
      // encloses/overlaps another claim's box (e.g. a typed-check claim whose picture box IS a tick widget's box!).
      const gBox = cleanBox(g.where?.box);
      if (itemBox && gBox && boxContainsOrStronglyOverlaps(itemBox, gBox)) {
        // Two distinct committed vendor frames stacked (e.g. a grid popup over a box) are paired in Step 3, NOT merged as a conflict.
        if (item.committedUrl && g.committedUrl && item.committedUrl !== g.committedUrl) return false;
        return true;
      }
      return false;
    });
    if (!match) {
      groups.push({ ...item, structure: { kinds: structuralKindsFromEvidence(item.structure) } });
    } else {
      const mergedKinds = [...new Set([...match.structure.kinds, ...structuralKindsFromEvidence(item.structure)])];
      match.structure = { kinds: mergedKinds };
      if (!match.committedUrl && item.committedUrl) match.committedUrl = item.committedUrl;
      if (!match.container && item.container) match.container = item.container;
      if (!match.appearance && item.appearance) match.appearance = item.appearance;
      if (item.wordsRaisedQuestion === true) match.wordsRaisedQuestion = true;
      if (item.shown === true) match.shown = true;
      if (item.covered === true) match.covered = true;
    }
  }

  // Step 2: decide each joined candidate.
  const decided = [];
  for (const group of groups) {
    const verdict = decideCheckKind(group, { nowMs });
    if (verdict !== null) decided.push(verdict);
  }

  // Step 3: pair escalating checks (`pairedWith`: tick -> grid/slide, wait -> tick).
  const ticks = decided.filter(v => v.kind === 'tick' && v.certainty !== 'unknown');
  const paired = decided.map(v => {
    if (v.pairedWith !== null) return v;
    if ((v.kind === 'grid' || v.kind === 'slide') && v.vendor !== null) {
      const sameVendor = ticks.filter(t => t.vendor === v.vendor);
      let ownerTick = null;
      if (activeBoxKey) ownerTick = sameVendor.find(t => t.key === activeBoxKey) ?? null;
      if (!ownerTick && v.container) ownerTick = sameVendor.find(t => t.container === v.container) ?? null;
      if (!ownerTick && sameVendor.length === 1) ownerTick = sameVendor[0];
      if (ownerTick) {
        return frozen({ ...v, pairedWith: ownerTick.key, container: v.container ?? ownerTick.container });
      }
    }
    return v;
  });

  return frozen(paired);
}

/**
 * Who may act on a verdict (DESIGN.md Revision 2):
 *  - `autonomousClick`: ONLY `certain` (never `agreed`, `structure`, or `unknown`; the bounded first-party label-based
 *    tick reach is enforced by its own explicit flag, never widened here).
 *  - `solverRoute`: `certain` (never `unknown`; `agreed` journals "would have clicked" without autonomous clicking).
 *  - `typedForm` / `toolOrder`: `certain`, `agreed`, or `structure` (for `typed`, kind must be `'typed'`).
 *  - `wouldClickJournal`: true when `certainty === 'agreed'` and `kind !== 'unknown'` (K1.19: journals kind + certainty only).
 */
export function verdictActionPolicy(verdict) {
  if (!verdict || verdict.kind === 'unknown' || verdict.certainty === 'unknown') {
    return frozen({ autonomousClick: false, solverRoute: false, typedForm: false, toolOrder: false, wouldClickJournal: false });
  }
  const certain = verdict.certainty === 'certain';
  const agreed = verdict.certainty === 'agreed';
  return frozen({
    autonomousClick: certain,
    solverRoute: certain,
    typedForm: verdict.kind === 'typed' && (certain || agreed || verdict.certainty === 'structure'),
    toolOrder: certain || agreed || verdict.certainty === 'structure',
    wouldClickJournal: agreed,
  });
}
