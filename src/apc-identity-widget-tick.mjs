// CAPTCHASOLVE1112 Part 5 (builder a reviewer, 12 Dec 2026): the account lane's (Camoufox / Playwright Firefox)
// verification-box tick, carrying T5's both guards, the account lane's credential hard line (regionCredential),
// row 5.14's nested-frame coordinate & control-frame rules, and A4's confirmation wait rule.
//
// Why a standalone module:
//  - Keeps src/apc-identity-kernel.mjs concise and keeps the pure helpers unit-testable without launching Firefox.
//  - Reuses existing vocabularies and page-side functions (src/apc-signin-fields.mjs, src/apc-identity-challenge-view.mjs,
//    src/browser-kernel-playwright-runtime.mjs's widgetContainerPick) — adds ZERO new vendor or captcha word patterns (T7).
//
// Guards (T5, Advisor 13, row 5.7, row 5.9, row 5.14):
//  1. Covered box refused:
//     (a) Playwright's own actionability check (`locator.click({ trial: true, force: false, timeout: 2500 })`) inside the
//         box's frame;
//     (b) Parent-document frame-owner hit test (`widgetFrameAtPointInDocument`, imported unchanged from apc-signin-fields.mjs)
//         walking EVERY ancestor frame from the box's frame up to `mainFrame`, using each child frame's OWN CSS viewport
//         coordinates mapped through the frame element's border/padding and rendered scale. Checked TWICE: once after the
//         mouse approach move and BEFORE `mouse.down()`, and once again between `mouse.down()` and `mouse.up()`.
//  2. Frame lineage & origin verified at discovery AND at click time:
//     The exact Frame object reference must remain attached in `page.frames()`, with the identical ancestor chain and the
//     identical origin at every hop (mainFrame -> ... -> box frame). Any navigation, swap, or detach refuses the click
//     (if between down and up, moves to (2, 2) and releases so no click lands in any frame).
//  3. Credential hard line (row 5.9):
//     `regionCredential` (imported from apc-identity-challenge-view.mjs) inspects the box's frame + any frame nested in it
//     AND every other frame's inputs against the box's frame element rect (+ OVERLAP_MARGIN_PX = 8 px). Any credential
//     field inside or overlapping refuses the tick before any pointer motion.
//  4. Container pick (row 5.14 / D3 / T1 / T2) and confirmation wait (Advisor 10:27Z point 1):
//     When invoked before a press (`within`), scopes the pick by `containerRelationInDocument` + `widgetContainerPick`
//     (walking from the box's frame up to the pressed control's frame, so a form in a same-origin child frame away from
//     the corner with its box in a cross-site grandchild matches cleanly), and waits up to 3 s for confirmation (token
//     under the container, or checked box when no response field exists) unless `wait === false` (controls known to send
//     nothing).

import {
  containerRelationInDocument,
  elementContainerInDocument,
  elementSelectorInDocument,
  widgetFrameAtPointInDocument,
} from './apc-signin-fields.mjs';
import { OVERLAP_MARGIN_PX, regionCredential } from './apc-identity-challenge-view.mjs';
import { widgetContainerPick } from './browser-kernel-playwright-runtime.mjs';

// Same affordance pattern and vendor response-field selector as the session lane (zero new vendor/captcha words, T7).
const WIDGET_AFFORDANCE_LABEL = /\b(?:verify\s*(?:you\s*are\s*)?(?:a\s*)?human|i\s*am\s*(?:a\s*)?human|i\s*'?[a-z]*\s*not\s*(?:a\s*)?robot|confirm\s*(?:you\s*are\s*)?(?:a\s*)?human|not\s*(?:a\s*)?bot|human\s+verification)\b/iu;
const RESPONSE_FIELDS_IN_CONTAINER = 'textarea[name="g-recaptcha-response"], #g-recaptcha-response, textarea[name="h-captcha-response"], #h-captcha-response, textarea[name="cf-turnstile-response"], #cf-turnstile-response';
const FORM_CONFIRMATION_WAIT_MS = 3_000;

const frozen = value => Object.freeze(value);

// Page-side read matching apc-identity-challenge-view.mjs `frameInputs`: attribute data only, never a field value.
function readFrameInputsInPage() {
  const visible = el => {
    const style = globalThis.getComputedStyle(el);
    const box = el.getBoundingClientRect();
    return style.visibility !== 'hidden' && style.display !== 'none' && box.width > 0 && box.height > 0;
  };
  const out = [];
  for (const el of document.querySelectorAll('input, textarea')) {
    if (!visible(el)) continue;
    const box = el.getBoundingClientRect();
    out.push({
      tag: el.tagName.toLowerCase(), type: el.getAttribute('type'), autocomplete: el.getAttribute('autocomplete'),
      name: el.getAttribute('name'), id: el.id,
      label: [...(el.labels ?? [])].map(label => label.innerText).join(' '),
      placeholder: el.getAttribute('placeholder'), ariaLabel: el.getAttribute('aria-label'),
      inputmode: el.getAttribute('inputmode'), maxlength: el.getAttribute('maxlength'),
      box: { x: box.x, y: box.y, width: box.width, height: box.height },
    });
  }
  return out;
}

// Page-side read for an accessible checkbox label + surrounding container wording (no field values).
function checkboxSurfaceInPage(el) {
  const parts = [];
  const aria = el.getAttribute('aria-label');
  if (aria) parts.push(aria);
  const labelled = el.getAttribute('aria-labelledby');
  if (labelled) {
    for (const id of labelled.split(/\s+/u)) {
      const node = id ? document.getElementById(id) : null;
      if (node?.innerText) parts.push(node.innerText);
    }
  }
  for (const label of el.labels ?? []) if (label?.innerText) parts.push(label.innerText);
  const wrap = el.closest('label');
  if (wrap?.innerText) parts.push(wrap.innerText);
  if (parts.length === 0 && el.parentElement?.innerText) parts.push(el.parentElement.innerText);
  return parts.join(' ').normalize('NFKC').replace(/\s+/gu, ' ').trim().slice(0, 1_024);
}

/** Pure origin helper for a Playwright Frame; returns null when unreadable or opaque. */
export function frameOriginOf(frame) {
  try {
    const url = typeof frame?.url === 'function' ? frame.url() : '';
    if (!url || url === 'about:blank' || url === 'about:srcdoc') return url || null;
    const origin = new URL(url).origin;
    return origin && origin !== 'null' ? origin : url;
  } catch { return null; }
}

/**
 * Pure lineage snapshot for a Frame: ordered chain `[mainFrame, ..., frame]` and each hop's origin.
 * Returns null if the frame is detached or fails to reach `mainFrame` within 16 hops.
 */
export function frameLineageSnapshot(frame, mainFrame) {
  if (!frame || !mainFrame) return null;
  try { if (typeof frame.isDetached === 'function' && frame.isDetached()) return null; } catch { return null; }
  const chain = [];
  const origins = [];
  let at = frame;
  for (let hops = 0; hops < 16 && at; hops += 1) {
    try { if (typeof at.isDetached === 'function' && at.isDetached()) return null; } catch { return null; }
    chain.unshift(at);
    origins.unshift(frameOriginOf(at));
    if (at === mainFrame) return { chain, origins };
    try { at = typeof at.parentFrame === 'function' ? at.parentFrame() : null; } catch { return null; }
  }
  return null;
}

/** Pure T5 lineage comparison: same exact Frame objects at every hop and identical origins, none detached. */
export function frameLineageMatches(expected, current) {
  if (!expected || !current) return false;
  if (expected.chain.length !== current.chain.length) return false;
  for (let i = 0; i < expected.chain.length; i += 1) {
    if (expected.chain[i] !== current.chain[i]) return false;
    if (expected.origins[i] !== current.origins[i]) return false;
  }
  return true;
}

// Compute a frame's top-left viewport offset in page coordinates by walking frameElement bounding boxes.
async function frameViewportOffset(frame, mainFrame) {
  if (frame === mainFrame) return { x: 0, y: 0 };
  const el = await frame.frameElement().catch(() => null);
  if (!el) return null;
  const b = await el.boundingBox().catch(() => null);
  return b ? { x: b.x, y: b.y } : null;
}

// Check credential hard line (row 5.9) for a candidate checkbox's frame (or element box on main frame).
async function candidateHoldsOrOverlapsCredential(page, candidate) {
  const main = page.mainFrame();
  let box;
  let regionFrames;
  if (candidate.frame === main) {
    box = candidate.box;
    regionFrames = []; // main document inputs are checked via host overlap against the checkbox's box
  } else {
    const frameEl = await candidate.frame.frameElement().catch(() => null);
    if (!frameEl) return true; // fail closed
    box = await frameEl.boundingBox().catch(() => null);
    if (!box) return true;
    const nested = page.frames().filter(f => {
      for (let at = f.parentFrame?.(); at; at = at.parentFrame?.()) if (at === candidate.frame) return true;
      return false;
    });
    regionFrames = [candidate.frame, ...nested];
  }
  const read = frame => frame.evaluate(readFrameInputsInPage).catch(() => null);
  const region = [];
  for (const frame of regionFrames) region.push(await read(frame));
  const others = page.frames().filter(frame => !regionFrames.includes(frame));
  const host = [];
  for (const frame of others) {
    const offset = await frameViewportOffset(frame, main);
    host.push({ inputs: await read(frame), offset });
  }
  return regionCredential({ region, host, box, margin: OVERLAP_MARGIN_PX });
}

// Container relation between a candidate checkbox and a pressed control `{ frame, selector, strictControl }`.
async function candidateContainerRelation(candidate, within) {
  const found = candidate.frame;
  const controlFrame = within?.frame;
  if (!found || !controlFrame) return 'unreadable';
  try {
    if (found === controlFrame) {
      return await candidate.locator.evaluate(containerRelationInDocument, {
        control: within.selector, self: true, strictControl: within.strictControl === true,
      });
    }
    // Walk up from `found` until its parent is `controlFrame` (handles grandchild box in child-frame form, row 5.14!).
    let at = found;
    for (let hops = 0; hops < 8 && at && typeof at.parentFrame === 'function'; hops += 1) {
      const parent = at.parentFrame();
      if (parent === controlFrame) break;
      at = parent;
    }
    if (!at || typeof at.parentFrame !== 'function' || at.parentFrame() !== controlFrame) return 'apart';
    const ownerEl = await at.frameElement().catch(() => null);
    if (!ownerEl) return 'unreadable';
    try {
      const read = await ownerEl.evaluate(elementSelectorInDocument);
      if (!read || typeof read.selector !== 'string' || !read.selector) return 'unreadable';
      return await controlFrame.evaluate(containerRelationInDocument, {
        control: within.selector, owner: read.selector, strictControl: within.strictControl === true,
      });
    } finally {
      await ownerEl.dispose?.().catch(() => {});
    }
  } catch { return 'unreadable'; }
}

/**
 * Derive `{ frame, selector, sendsNothing, isTextInput, strictControl }` for a pressed control (Playwright Locator or
 * ElementHandle) on the account lane. Returns null when the control cannot be named.
 */
export async function accountPressWithin(target) {
  if (!target) return null;
  try {
    const read = typeof target.evaluate === 'function' ? await target.evaluate(elementSelectorInDocument) : null;
    if (!read || typeof read.selector !== 'string' || !read.selector) return null;
    const owner = typeof target.ownerFrame === 'function' ? await target.ownerFrame().catch(() => null) : null;
    const frame = owner ?? target._frame ?? (typeof target.page === 'function' ? target.page().mainFrame() : null);
    if (!frame) return null;
    return {
      frame, selector: read.selector,
      sendsNothing: read.sendsNothing === true, isTextInput: read.isTextInput === true,
      strictControl: true,
    };
  } catch { return null; }
}

// Find all visible, enabled, unticked verification checkboxes across all attached frames, then pick one (or none).
async function findAccountWidgetCandidate(page, within = null) {
  const main = page.mainFrame();
  const candidates = [];
  for (const frame of page.frames()) {
    try { if (frame.isDetached?.()) continue; } catch { continue; }
    const lineage = frameLineageSnapshot(frame, main);
    if (!lineage) continue;
    const group = frame.locator('input[type="checkbox"], [role~="checkbox"]');
    const count = Math.min(await group.count().catch(() => 0), 32);
    for (let i = 0; i < count; i += 1) {
      const locator = group.nth(i);
      try {
        if (await locator.isVisible().catch(() => false) !== true) continue;
        if (await locator.isEnabled().catch(() => true) !== true) continue;
        const surface = await locator.evaluate(checkboxSurfaceInPage).catch(() => '');
        if (!WIDGET_AFFORDANCE_LABEL.test(surface)) continue;
        const checked = await locator.isChecked().catch(() => false);
        if (checked) continue;
        const box = await locator.boundingBox().catch(() => null);
        if (!box || box.width <= 0 || box.height <= 0) continue;
        candidates.push({ locator, frame, lineage, box });
      } catch {}
    }
  }
  let pool = candidates;
  if (candidates.length > 1) {
    const outermost = [];
    for (let i = 0; i < candidates.length; i += 1) {
      const contained = candidates.some((other, j) => j !== i
        && candidates[i].box.x >= other.box.x && candidates[i].box.y >= other.box.y
        && candidates[i].box.x + candidates[i].box.width <= other.box.x + other.box.width
        && candidates[i].box.y + candidates[i].box.height <= other.box.y + other.box.height);
      if (!contained) outermost.push(i);
    }
    pool = outermost.map(index => candidates[index]);
  }
  if (within === null) return pool.length === 1 ? pool[0] : null;
  if (pool.length === 0) return null;
  const relations = [];
  for (const candidate of pool) relations.push(await candidateContainerRelation(candidate, within));
  const kept = widgetContainerPick(relations);
  return kept.length === 1 ? { ...pool[kept[0]], within } : null;
}

// Self-contained parent-document hit test + coordinate propagation for one frame-element hop (uses the same
// border + padding + rendered scale mapping as widgetFrameAtPointInDocument in src/apc-signin-fields.mjs).
export const FRAME_HOP_HIT_AND_MAP = new Function(`return function frameHopHitAndMap(el, point) {
  const ok = (${widgetFrameAtPointInDocument}).call(el, point.dx, point.dy);
  if (!ok) return null;
  const rect = el.getBoundingClientRect();
  const style = typeof globalThis.getComputedStyle === 'function' ? globalThis.getComputedStyle(el) : null;
  const scaleX = el.offsetWidth > 0 ? rect.width / el.offsetWidth : 1;
  const scaleY = el.offsetHeight > 0 ? rect.height / el.offsetHeight : 1;
  const insetX = ((Number.parseFloat(style?.borderLeftWidth) || 0) + (Number.parseFloat(style?.paddingLeft) || 0)) * scaleX;
  const insetY = ((Number.parseFloat(style?.borderTopWidth) || 0) + (Number.parseFloat(style?.paddingTop) || 0)) * scaleY;
  return { dx: rect.x + insetX + point.dx * scaleX, dy: rect.y + insetY + point.dy * scaleY };
}`)();

async function widgetTargetStillCurrent(page, candidate, cx, cy) {
  try {
    if (page.isClosed?.()) return false;
    const main = page.mainFrame();
    if (!page.frames().includes(candidate.frame)) return false;
    const nowLineage = frameLineageSnapshot(candidate.frame, main);
    if (!frameLineageMatches(candidate.lineage, nowLineage)) return false;
    if (candidate.frame === main) {
      return await candidate.locator.evaluate((element, point) => {
        const at = document.elementFromPoint(point.x, point.y);
        return at !== null && (at === element || element.contains(at) || at.contains(element));
      }, { x: cx, y: cy }) === true;
    }
    const local = await candidate.locator.evaluate(el => {
      const r = el.getBoundingClientRect();
      return { x: r.x, y: r.y, width: r.width, height: r.height };
    }).catch(() => null);
    if (!local || !(local.width > 0) || !(local.height > 0)) return false;
    let dx = local.x + local.width / 2;
    let dy = local.y + local.height / 2;
    let atFrame = candidate.frame;
    for (let hops = 0; hops < 8 && atFrame && atFrame !== main; hops += 1) {
      const ownerEl = await atFrame.frameElement().catch(() => null);
      if (!ownerEl) return false;
      try {
        const hit = await ownerEl.evaluate(FRAME_HOP_HIT_AND_MAP, { dx, dy }).catch(() => null);
        if (!hit) return false;
        dx = hit.dx;
        dy = hit.dy;
      } finally {
        await ownerEl.dispose?.().catch(() => {});
      }
      atFrame = atFrame.parentFrame();
    }
    return atFrame === main;
  } catch { return false; }
}

// Look-only (unarmed): reports `{ performed: false, confirmed: false }` when an unticked verification box stands in
// the control's container (and holds no credential), else null. Never clicks anything.
export async function accountUnconfirmedWidget(page, within = null) {
  try {
    const candidate = await findAccountWidgetCandidate(page, within);
    if (candidate === null) return null;
    if (await candidateHoldsOrOverlapsCredential(page, candidate)) return null;
    return frozen({ performed: false, confirmed: false });
  } catch { return null; }
}

/**
 * Tick one verification checkbox on the account lane (armed callers ONLY), honouring T5's both guards, the credential
 * hard line (row 5.9), container pick (row 5.14), and confirmation wait (Advisor 10:27Z point 1).
 * Returns null when no candidate exists; `{ performed: false, confirmed: false, refused }` when refused by a guard;
 * or `{ performed: true, confirmed }`.
 */
export async function tickAccountWidget(page, { within = null, wait = true, deadlineAtMs = Date.now() + 8_000, journal = () => {} } = {}) {
  const remaining = () => deadlineAtMs - Date.now();
  if (remaining() < 1_000) return null;
  const candidate = await findAccountWidgetCandidate(page, within);
  if (candidate === null) return null;
  // Row 5.9: credential hard line before any pointer motion.
  if (await candidateHoldsOrOverlapsCredential(page, candidate)) {
    return frozen({ performed: false, confirmed: false, refused: 'credential' });
  }
  // Container locator for A2 response-field confirmation check.
  let containerLocator = null;
  if (within !== null && within.frame && within.selector) {
    try {
      const read = await within.frame.evaluate(elementContainerInDocument, { selector: within.selector });
      if (read && typeof read.selector === 'string' && read.selector && read.selector.length <= 1_024) {
        containerLocator = within.frame.locator(read.selector);
      }
    } catch { containerLocator = null; }
  }
  const tokenUnder = async () => {
    try {
      const scope = containerLocator ?? (within?.frame ?? page.mainFrame());
      const read = scope.locator(RESPONSE_FIELDS_IN_CONTAINER);
      if (await read.count() > 0) {
        return await read.first().evaluate(node => `${node?.value ?? ''}`.length > 20) === true;
      }
    } catch {}
    return false;
  };
  const confirmed = async () => {
    if (containerLocator !== null) {
      const hasField = await containerLocator.locator(RESPONSE_FIELDS_IN_CONTAINER).count().catch(() => 0);
      if (hasField > 0) return await tokenUnder();
      return await candidate.locator.isChecked().catch(() => false);
    }
    return (await candidate.locator.isChecked().catch(() => false)) || await tokenUnder();
  };

  let performed = false;
  let refused = null;
  try {
    // T5 Guard 1a: Playwright's own actionability trial (scrolls into view, verifies pointer hits the box inside its frame).
    await candidate.locator.click({ trial: true, force: false, modifiers: [], timeout: Math.min(2_500, Math.max(200, remaining())) });
    const box = await candidate.locator.boundingBox().catch(() => null);
    if (!box || box.width <= 0 || box.height <= 0) { refused = 'geometry_lost'; }
    else {
      const cx = box.x + box.width / 2;
      const cy = box.y + box.height / 2;
      const commitGuard = globalThis[Symbol.for('apc.commitnear34.guard')];
      const runPointer = async () => {
        await page.mouse.move(cx - 8 - Math.random() * 6, cy + 5 + Math.random() * 5, { steps: 3 });
        await page.mouse.move(cx, cy, { steps: 2 });
      // T5 Guard 1b + Guard 2 BEFORE button down (covers frame swaps or overlays during approach motion with zero input).
      if (!await widgetTargetStillCurrent(page, candidate, cx, cy)) {
        refused = 'target_changed';
      } else {
        const pressMs = 40 + Math.floor(Math.random() * 80);
        const pressedAt = Date.now();
        await page.mouse.down();
        if (!await widgetTargetStillCurrent(page, candidate, cx, cy)) {
          // Abort path (same as session lane Note 4): release at (2, 2) so no click lands in any frame.
          await page.mouse.move(2, 2, { steps: 2 }).catch(() => {});
          await page.mouse.up().catch(() => {});
          refused = 'target_changed';
        } else {
          const left = pressMs - (Date.now() - pressedAt);
          if (left > 0) await new Promise(resolve => setTimeout(resolve, left));
          await page.mouse.up();
          performed = true;
        }
      }
      };
      await (typeof commitGuard?.withoutCommit === 'function' ? commitGuard.withoutCommit(runPointer) : runPointer());
    }
  } catch {
    refused = refused ?? 'not_actionable';
  }
  try { journal({ op: performed ? 'widget_tick' : 'widget_refused', ...(refused ? { reason: refused } : {}) }); } catch {}
  if (!performed) return frozen({ performed: false, confirmed: false, ...(refused ? { refused } : {}) });
  if (wait === false) return frozen({ performed: true, confirmed: await confirmed().catch(() => false) });
  const waitMs = Math.min(FORM_CONFIRMATION_WAIT_MS, Math.max(0, deadlineAtMs - Date.now()));
  const untilMs = Date.now() + waitMs;
  while (Date.now() < untilMs) {
    if (await confirmed()) return frozen({ performed: true, confirmed: true });
    await new Promise(resolve => setTimeout(resolve, 150));
  }
  return frozen({ performed: true, confirmed: await confirmed().catch(() => false) });
}
