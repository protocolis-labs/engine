// CAPTCHAKIND1112 K1 (Revision 2, builder a reviewer, 12 Dec 2026): local bundled CLIP appearance adapter
// (withdraw-only, K3-measured 224x224 letterbox + 7-prompt v2 set, 300 ms limit). Kept separate from
// src/browser-kernel-check-kind.mjs so the browser runtime's static import graph stays free of
// challenge-solver-models.mjs's dynamic store shim (preserving warm-planning-record's static closure).

import { loadSolverModels, solverModelStatus } from './challenge-solver-models.mjs';
import { APPEARANCE_TIMEOUT_MS, TYPED_TICK_VETO_LINE } from './pure/check-kind.mjs';
import { APPEARANCE_PROMPTS, PROMPT_KINDS, runAppearanceBounded } from './browser-kernel-check-kind.mjs';

/**
 * Local bundled CLIP appearance scorer (withdraw-only, K3-measured, K1.8: image stays strictly in memory).
 */
const warmRoots = new Set();
const loadingPromises = new Map();

export function isBundledClipWarm(stateRoot) {
  return typeof stateRoot === 'string' && warmRoots.has(stateRoot);
}

function loadOnce(stateRoot) {
  let pending = loadingPromises.get(stateRoot);
  if (!pending) {
    pending = loadSolverModels({ stateRoot }).then(entry => {
      warmRoots.add(stateRoot);
      return entry;
    }).catch(err => {
      loadingPromises.delete(stateRoot);
      throw err;
    });
    loadingPromises.set(stateRoot, pending);
  }
  return pending;
}

export async function scoreWithBundledClip({ stateRoot, image, timeoutMs = APPEARANCE_TIMEOUT_MS } = {}) {
  if (!stateRoot || !Buffer.isBuffer(image) || image.length === 0) return { status: 'unavailable' };
  let status;
  try { status = solverModelStatus({ stateRoot }); } catch { status = { available: false }; }
  if (status?.available !== true) return { status: 'unavailable' };
  return runAppearanceBounded(async () => {
    const entry = await loadOnce(stateRoot);
    // K3-measured letterbox view (ADVISOR-READ.md point 3): pad the claimed picture element to a 224x224 square with
    // white background so aspect-ratio cropping never cuts off a wide tick box's words ("I'm not a robot").
    const { data, info } = await entry.sharp(image).ensureAlpha()
      .resize(224, 224, { fit: 'contain', background: { r: 255, g: 255, b: 255, alpha: 1 } })
      .raw().toBuffer({ resolveWithObject: true });
    const raw = new entry.RawImage(new Uint8ClampedArray(data), info.width, info.height, 4);
    const verdict = await entry.clip(raw, [...APPEARANCE_PROMPTS]);
    if (!Array.isArray(verdict) || verdict.length === 0) return { status: 'silent' };
    const byLabel = Object.fromEntries(verdict.map(row => [row.label, Number(row.score)]));
    const scores = {};
    for (let i = 0; i < PROMPT_KINDS.length; i += 1) {
      const val = byLabel[APPEARANCE_PROMPTS[i]];
      scores[PROMPT_KINDS[i]] = Number.isFinite(val) ? val : 0;
    }
    return { status: 'scored', scores, vetoLine: TYPED_TICK_VETO_LINE, mode: 'withdraw_only' };
  }, { timeoutMs });
}

/** Warm the bundled CLIP model off the op's path (fire-and-forget, K1.24). Never throws. */
export function warmBundledClip(stateRoot) {
  if (!stateRoot) return Promise.resolve();
  return Promise.resolve().then(async () => {
    try {
      if (solverModelStatus({ stateRoot })?.available === true) { await loadOnce(stateRoot); }
    } catch { /* unavailable or load error: model counts as silent */ }
  });
}

// Register the optional scorer on a process-wide symbol when imported by owner.mjs or a caller, so the runtime uses
// it without statically importing challenge-solver-models.mjs.
globalThis[Symbol.for('apc.checkKindClipAdapter')] = Object.freeze({
  score: scoreWithBundledClip,
  warm: warmBundledClip,
  isWarm: isBundledClipWarm,
});
