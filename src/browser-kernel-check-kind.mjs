// CAPTCHAKIND1112 K1 (Revision 2, builder a reviewer, 12 Dec 2026): the runtime check-kind evidence reader,
// per-(documentGeneration, key) verdict latch, and withdraw-only local CLIP appearance adapter.
//
// Design properties (DESIGN.md Revision 2 + qa/captchakind1112/ROWS.md):
//  - Committed frame URLs come from the browser's frame tree (`frame.url()`), NEVER from the page's `src` attribute
//    (Z8 / K1.10).
//  - Zero extra page round-trips on clean pages (X.2): frames are inspected from `page.frames()` first; structural
//    frame reads only touch frames whose committed URL is on the vendor table (multi-kind sets) or frames already
//    flagged by structure.
//  - Latched per `(documentGeneration, key)` (K1.16, K1.24): cold vs warm calls and two consumers reading the same
//    check receive the exact same verdict until the document changes or the check itself changes.
//  - Model warming off the op's path (`warmAppearance`, K1.24): fire-and-forget preload so the first live check does
//    not miss the 300 ms appearance budget (`APPEARANCE_TIMEOUT_MS`).
//  - 300 ms time limit on appearance (K1.5): if the model is missing, slower than 300 ms, or throws, appearance counts
//    as silent (`{ status: 'timeout' | 'error' | 'unavailable' }`) and the verdict stays `structure`.
//  - For a `typed` claim, appearance is shown the claimed PICTURE ELEMENT ALONE (K1.24), never the whole form, and the
//    image bytes stay strictly in memory — never written to any file, journal, or log (K1.8).
//  - Describe (`readStructureVerdicts`, K1.25): reports the structure-level verdicts ONLY and NEVER reads pixels.
//  - Safe journal for `agreed` (K1.19): journals `{ op: 'check_kind_would_click', kind, certainty }` only — zero
//    pixels, zero page text, zero URLs.

import { createRequire } from 'node:module';
import { captchaWidgetRole } from './pure/captcha-widget.mjs';
import {
  APPEARANCE_TIMEOUT_MS,
  decideCheckKind,
  resolveChecks,
  verdictActionPolicy,
} from './pure/check-kind.mjs';

// K3-measured compact 7-prompt set (p95 145 ms, well inside APPEARANCE_TIMEOUT_MS = 300 ms; REAL-STILLS-REPORT.md &
// ADVISOR-READ.md): withdraw-only tick veto at TYPED_TICK_VETO_LINE = 0.3.
export const APPEARANCE_PROMPTS = Object.freeze([
  "an I'm not a robot checkbox",
  'an image selection puzzle with a grid of small photos',
  'a jigsaw piece to slide into a gap',
  'a button that says press and hold',
  'distorted letters and numbers to type into a box',
  'a loading spinner',
  'an ordinary web page',
]);
export const PROMPT_KINDS = Object.freeze(['tick', 'grid', 'slide', 'hold', 'typed', 'wait', 'none']);
export const COLD_TYPED_WAIT_MS = 2_000;

const frozen = value => Object.freeze(value);

function originOfUrl(url) {
  try {
    const parsed = new URL(String(url ?? ''));
    return parsed.origin && parsed.origin !== 'null' ? parsed.origin : '';
  } catch { return ''; }
}

function frameLineageOf(frame, mainFrame) {
  const parts = [];
  let at = frame;
  for (let hops = 0; hops < 16 && at; hops += 1) {
    parts.unshift(at === mainFrame ? 'main' : (originOfUrl(at.url?.()) || 'frame'));
    if (at === mainFrame) break;
    at = typeof at.parentFrame === 'function' ? at.parentFrame() : null;
  }
  return parts.join('>');
}

/**
 * Bound an async appearance call to `timeoutMs` (default 300 ms, K1.5). Never throws; never waits past the limit.
 */
export async function runAppearanceBounded(work, { timeoutMs = APPEARANCE_TIMEOUT_MS } = {}) {
  let timer = null;
  const started = Date.now();
  try {
    const settled = Promise.resolve().then(work);
    settled.catch(() => {});
    const expired = new Promise(resolve => {
      timer = setTimeout(() => resolve({ status: 'timeout', elapsedMs: Date.now() - started }), Math.max(1, timeoutMs));
    });
    const out = await Promise.race([settled, expired]);
    if (!out || typeof out !== 'object') return { status: 'silent' };
    return out;
  } catch {
    return { status: 'error' };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Create a per-runtime check-kind verdict reader with a `(documentGeneration, key)` latch (K1.16, K1.24),
 * background model warmer, safe `agreed` journal (K1.19), and structure-only mode for `describe` (K1.25).
 */
export function createCheckKindReader({
  stateRoot = null,
  appearanceScorer = null,
  journal = () => {},
  clock = () => Date.now(),
} = {}) {
  let latchedGeneration = null;
  const latch = new Map(); // key -> verdict
  const waitFirstSeen = new Map(); // key -> firstSeenMs (for Z12 / K1.18 wait deadline)
  let coldTypedWaitUsed = false; // K1.29: at most ONE cold 2 s wait per loaded-model cycle, and ONLY for a typed claim.

  const ensureGeneration = generation => {
    if (generation !== latchedGeneration) {
      latchedGeneration = generation;
      latch.clear();
      waitFirstSeen.clear();
    }
  };

  /** Warm the local CLIP model off the op's path (fire-and-forget, K1.24). Never throws. */
  function ensureClipAdapter() {
    const existing = globalThis[Symbol.for('apc.checkKindClipAdapter')];
    if (existing) return existing;
    if (!stateRoot) return null;
    try {
      const req = createRequire(import.meta.url);
      req('./browser-kernel-check-kind-clip.mjs');
    } catch { /* unavailable in stripped test double */ }
    return globalThis[Symbol.for('apc.checkKindClipAdapter')] ?? null;
  }

  function warmAppearance() {
    const adapter = ensureClipAdapter();
    if (!stateRoot || !adapter) return null;
    // The adapter deduplicates a concurrent load and keeps the model for its
    // idle window. Do not retain a resolved promise: after unload, the next
    // first sign of a check must warm CLIP again.
    return adapter.warm(stateRoot);
  }

  /**
   * Gather vendor-frame evidence directly from the browser's frame tree (committed URLs only, NEVER `src` attributes!).
   * No pixel reads; zero extra page round-trips on pages with no vendor frames (X.2).
   */
  async function gatherVendorFrameEvidences(page, { frameContainerOf = null } = {}) {
    if (!page || typeof page.frames !== 'function') return [];
    const main = typeof page.mainFrame === 'function' ? page.mainFrame() : null;
    const evidences = [];
    for (const frame of page.frames()) {
      if (frame === main) continue;
      try { if (typeof frame.isDetached === 'function' && frame.isDetached()) continue; } catch { continue; }
      const committedUrl = typeof frame.url === 'function' ? frame.url() : '';
      const roleProbe = captchaWidgetRole(committedUrl);
      if (roleProbe === null) continue;
      const frameEl = typeof frame.frameElement === 'function' ? await frame.frameElement().catch(() => null) : null;
      let shown = false;
      let box = null;
      let elementId = null;
      if (frameEl) {
        try {
          shown = typeof frameEl.isVisible === 'function' ? await frameEl.isVisible().catch(() => false) : true;
          box = typeof frameEl.boundingBox === 'function' ? await frameEl.boundingBox().catch(() => null) : null;
          elementId = typeof frameEl.getAttribute === 'function' ? await frameEl.getAttribute('id').catch(() => null) : null;
          if (!box || box.width < 20 || box.height < 20) shown = false;
        } finally {
          await frameEl.dispose?.().catch(() => {});
        }
      }
      const role = captchaWidgetRole(committedUrl, { width: box?.width ?? null, height: box?.height ?? null });
      if (!shown || !role || role.badge || role.kinds.length === 0) continue;

      // For multi-kind vendor frames (e.g. hCaptcha challenge: grid vs slide; Turnstile: wait vs tick), read minimal
      // structure inside the committed frame to pick the exact kind (Revision 2 / K-A / K1.13).
      let structure = null;
      if (role.kinds.length > 1 && typeof frame.evaluate === 'function') {
        structure = await frame.evaluate(() => {
          const checkboxes = document.querySelectorAll('input[type="checkbox"], [role~="checkbox"]').length;
          const sliders = document.querySelectorAll('input[type="range"], [role="slider"], [draggable="true"], .drag-handle, [data-drag]').length;
          const cells = document.querySelectorAll('[role="gridcell"], .task-image, td.rc-imageselect-tile, [role="button"][data-i]').length;
          const spinner = document.querySelectorAll('[role="progressbar"], [aria-busy="true"], .spinner').length;
          return {
            hasCheckbox: checkboxes === 1,
            hasSlider: sliders >= 1,
            hasDragTask: sliders >= 1,
            cells,
            hasWaitIndicator: spinner >= 1 && checkboxes === 0,
          };
        }).catch(() => null);
      }

      const lineage = frameLineageOf(frame, main);
      const origin = originOfUrl(committedUrl);
      const key = `${lineage}|${origin}|${elementId || role.role}`;
      const container = typeof frameContainerOf === 'function' ? await frameContainerOf(frame).catch(() => null) : null;
      const firstSeen = waitFirstSeen.get(key) ?? clock();
      if (!waitFirstSeen.has(key)) waitFirstSeen.set(key, firstSeen);
      evidences.push({
        key,
        committedUrl,
        shown,
        where: { frameLineage: lineage, origin, box },
        container,
        structure,
        waitDeadlineAtMs: role.kinds.includes('wait') ? firstSeen + 15_000 : undefined,
      });
    }
    return evidences;
  }

  /**
   * Resolve checks for a document generation, latching each verdict by `(documentGeneration, key)`.
   *  - `allowPixels = false` (default, used by `describe` — K1.25): structure-only, NEVER reads pixels or runs CLIP.
   *  - `allowPixels = true` (used where the engine engages — typed offer, gate, solver): runs bounded appearance
   *    (300 ms) ONLY on unlatched structural non-vendor claims that supply `capturePicture()`, and journals safe
   *    `{ op: 'check_kind_would_click', kind, certainty }` if any claim reaches `agreed` (K1.19).
   */
  async function evaluateChecks({
    documentGeneration = 1,
    evidences = [],
    allowPixels = false,
    activeBoxKey = null,
    timeoutMs = APPEARANCE_TIMEOUT_MS,
  } = {}) {
    ensureGeneration(documentGeneration);
    const nowMs = clock();

    // First run pure resolution without pixels to join overlapping claims (so conflicting claims become `unknown`
    // with ZERO model calls — K1.4 twin!).
    const preResolved = resolveChecks(evidences, { nowMs, activeBoxKey });
    if (!allowPixels) {
      return preResolved.map(v => latch.get(v.key) ?? v);
    }

    const unlatchedColdKeys = new Set();
    const enriched = [];
    for (const item of evidences) {
      const key = item.key ?? `${item.where?.frameLineage || 'main'}|${item.where?.origin || ''}|${item.elementId ?? 'el'}`;
      if (latch.has(key)) {
        enriched.push({ ...item, _latched: latch.get(key) });
        continue;
      }
      // Only call appearance on structural non-vendor claims that are NOT already in conflict and supply a picture capture!
      const pre = preResolved.find(v => v.key === key);
      let appearance = item.appearance ?? null;
      if (pre && pre.certainty === 'structure' && pre.vendor === null && pre.by === 'structure'
        && appearance === null && typeof item.capturePicture === 'function') {
        const adapter = ensureClipAdapter();
        // K1.28/K1.29: if the scorer is registered and not yet warm, trigger background warm now.
        const isWarm = typeof appearanceScorer === 'function' ? true : adapter?.isWarm?.(stateRoot) === true;
        // A model that has survived its idle window starts a new cold cycle;
        // warm cycles never spend the cold typed allowance.
        if (isWarm) coldTypedWaitUsed = false;
        if (adapter && !isWarm) warmAppearance();
        // K1.29 (Advisor ruling): ONLY a `typed` claim waits up to 2 s once per session while cold; warm stays at 300 ms!
        let callTimeout = timeoutMs;
        if (pre.kind === 'typed' && !isWarm && !coldTypedWaitUsed && adapter) {
          coldTypedWaitUsed = true;
          callTimeout = Math.max(timeoutMs, COLD_TYPED_WAIT_MS);
        }
        const scoreFn = typeof appearanceScorer === 'function'
          ? appearanceScorer
          : adapter ? async img => adapter.score({ stateRoot, image: img.image, timeoutMs: callTimeout }) : null;
        if (!scoreFn) { enriched.push({ ...item, appearance: { status: 'unavailable' } }); continue; }
        appearance = await runAppearanceBounded(async () => {
          const captured = await item.capturePicture();
          if (!captured || !Buffer.isBuffer(captured.image)) return { status: 'silent' };
          return await scoreFn({ image: captured.image, width: captured.width, height: captured.height, claimKind: pre.kind });
        }, { timeoutMs: callTimeout });
        // K1.29: if the model was still cold and timed out, do NOT latch `structure` — re-evaluate once warm on the next look!
        if (appearance?.status === 'timeout' || (!isWarm && appearance?.status !== 'scored')) unlatchedColdKeys.add(key);
      }
      enriched.push({ ...item, appearance });
    }

    const finalVerdicts = resolveChecks(enriched, { nowMs, activeBoxKey }).map(v => {
      const cached = latch.get(v.key);
      if (cached) return cached;
      if (!unlatchedColdKeys.has(v.key)) latch.set(v.key, v);
      const policy = verdictActionPolicy(v);
      if (policy.wouldClickJournal === true) {
        // K1.19: safe journal — kind and certainty ONLY; never pixels, never page text, never URLs.
        try { journal(frozen({ op: 'check_kind_would_click', kind: v.kind, certainty: v.certainty })); } catch {}
      }
      return v;
    });
    return frozen(finalVerdicts);
  }

  /** Direct pure verdict for a single evidence item with latch lookup (used by the typed finder consumer). */
  function latchedVerdict(documentGeneration, key) {
    ensureGeneration(documentGeneration);
    return latch.get(key) ?? null;
  }

  function clearLatch() {
    latch.clear();
    waitFirstSeen.clear();
  }

  return frozen({
    warmAppearance,
    gatherVendorFrameEvidences,
    evaluateChecks,
    latchedVerdict,
    clearLatch,
    decideCheckKind,
    resolveChecks,
  });
}
