// The done feature's proof read: one synchronous evaluation in the isolated
// world, reached through the task look's read port (task-look-read.mjs) only
// when the owner asks at the gated finish of a host-bound task. It composes
// the source reader (browser-page-task-proof.mjs) and the whole-document guard
// walk (browser-page-task-guards.mjs) and adds what the finish's own evidence
// look used to lend them: where each answer value and each constraint source
// stands, and whether it is displayed.
//
// Display is stated by exact DOM facts of this same evaluation, per node: its
// client rectangles lie whole inside the layout view, and at the middle and
// both ends of each rectangle the topmost element is the node or inside it
// (open shadow trees followed; a closed host over it is a cover). No page
// write, listener, script-world access, screenshot or model. A node that is
// not displayed now has no displayed receipt; none is invented.
//
// Time (CERT r4, the director's ruling from real-page measurement). This one evaluation has two budgets of
// its own, both inside what the host says is left of the gated finish's total ceiling (`budget.totalMs`):
// the guard walk (400 ms) and the projection read (600 ms: everything else here, i.e. where the answer values
// stand, the constraint sources, the list keys and the projection itself). A part that runs out of its time
// states nothing (no guard fact, no projection) and the result names the stage that ran out (`budget.stage`);
// it never returns a partial fact in its place.
import { pageFunctionOfText } from './page-function-text.mjs';
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';
import { wallProbeArgs } from './browser-kernel-wall-vocabulary.mjs';
import { taskProofProjectionInPage } from './browser-page-task-proof.mjs';
import { taskProofGuardsInDocument } from './browser-page-task-guards.mjs';

// CAPS item 3. Which answer occurrences the read measures. A value standing at most `perValue` (12) times: every
// occurrence, as before. A value standing more often: the occurrences inside a list (a list element or a list member
// around it, open shadow trees followed) are measured, and those outside every list are counted, not measured: they
// cannot be a member's cell, so their relation to the population is no fact a rule reads. At most `measured` (128)
// occurrences are measured in all; more leave the walk incomplete (`answer_occurrences`), so a refusal stands where an
// occurrence's relation to the population matters and would be unread. Self-contained: it is serialized into the page.
export const TASK_PROOF_ANSWER_OCCURRENCE_LIMITS = Object.freeze({ perValue: 12, measured: 128 });
export function selectAnswerOccurrences(found, limits = { perValue: 12, measured: 128 }) {
  const listed = 'ol,ul,table,[role="list"],[role="grid"],[role="tree"],[role="listbox"],[role="feed"],li,article,tr,[role="listitem"],[role="row"],[role="option"],[role="article"]';
  const inList = element => {
    for (let node = element, depth = 0; node && depth <= 400; node = node.parentNode ?? node.host ?? null, depth++) if (node.nodeType === 1 && node.matches(listed)) return true;
    return false;
  };
  const kept = new Map();
  let outside = 0, measured = 0;
  for (const [value, nodes] of found) {
    const chosen = nodes.length > limits.perValue ? nodes.filter(inList) : nodes;
    outside += nodes.length - chosen.length; measured += chosen.length; kept.set(value, chosen);
  }
  return { kept, outside, measured, complete: measured <= limits.measured };
}

function taskProofReadInDocumentSource(options) {
  const input = options !== null && typeof options === 'object' ? options : {};
  const context = input.context !== null && typeof input.context === 'object' ? input.context : {};
  const projectionReader = (__APC_TASK_PROOF_READER__);
  const guardReader = (__APC_TASK_PROOF_GUARDS__);
  const guardRules = __APC_TASK_PROOF_WALL_RULES__;
  const selectOccurrences = (__APC_TASK_PROOF_OCCURRENCES__);
  const started = performance.now();
  const allow = input.budget !== null && typeof input.budget === 'object' ? input.budget : {};
  const within = (value, most) => Math.max(0, Math.min(most, Number.isFinite(value) ? value : most));
  const totalMs = within(allow.totalMs, 2500), guardWalkMs = within(allow.guardWalkMs, 400), projectionMs = within(allow.projectionMs, 600);
  let guardSpent = 0, ranOut = null, ranOutPart = null;
  const out = (stage, part) => { if (ranOut === null) { ranOut = stage; ranOutPart = part; } };
  const totalLeft = () => totalMs - (performance.now() - started);
  // The projection read is everything in this evaluation but the guard walk.
  const projectionLeft = () => Math.min(projectionMs - (performance.now() - started - guardSpent), totalLeft());
  const reader = request => {
    const left = projectionLeft(), part = request.mode === 'full' ? 'projection' : request.mode;
    if (!(left > 0)) { out('projection read', part);
      return { complete: false, available: false, reads: [], nodes: [], reason: 'projection_budget', availability: { unknown: true, budgetExceeded: true, capsHit: ['budget'] } }; }
    let result;
    try { result = projectionReader({ ...request, budgetMs: left }); }
    catch { return { complete: false, available: false, reads: [], availability: { unknown: true, readerError: true } }; }
    if ((result?.capsHit ?? result?.availability?.capsHit ?? []).includes?.('budget')) out('projection read', part);
    return result;
  };
  const norm = value => String(value ?? '').normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const W = document.documentElement.clientWidth, H = document.documentElement.clientHeight;
  const capsHit = [];
  // The topmost element at a point, followed into open shadow trees.
  const topAt = (x, y) => {
    let at = document.elementFromPoint(x, y);
    for (let depth = 0; at?.shadowRoot && depth < 32; depth++) {
      const inner = at.shadowRoot.elementFromPoint(x, y);
      if (!inner || inner === at) break;
      at = inner;
    }
    return at;
  };
  const inside = (element, at) => {
    for (let node = at, depth = 0; node && depth < 400; node = node.parentNode ?? node.host ?? null, depth++) if (node === element) return true;
    return false;
  };
  const rendered = element => {
    try { return typeof element.checkVisibility !== 'function' || element.checkVisibility({ visibilityProperty: true, opacityProperty: true }); }
    catch { return false; }
  };
  // One node's display: exact rectangles and hit tests, nothing else.
  const displayOf = (element, range = null) => {
    let rects = [];
    try { rects = [...(range ?? element).getClientRects()].filter(rect => rect.width > 0 && rect.height > 0); } catch { rects = []; }
    if (!rects.length || rects.length > 32 || !rendered(element)) return { box: null, inView: false, hitTest: false, uncovered: false };
    const left = Math.min(...rects.map(rect => rect.left)), top = Math.min(...rects.map(rect => rect.top));
    const right = Math.max(...rects.map(rect => rect.right)), bottom = Math.max(...rects.map(rect => rect.bottom));
    const inView = rects.every(rect => rect.left >= 0 && rect.top >= 0 && rect.right <= W && rect.bottom <= H);
    let met = inView;
    if (met) for (const rect of rects) {
      // CORE-4 (the director's PRESENTATION ruling, measured on a real page): the browser hit-tests boxes snapped to
      // whole pixels, so a point within one pixel of a fractional edge can fall outside the node's own snapped box and
      // meet its container though nothing covers the node. Each end is sampled two pixels inside (a quarter of a
      // narrower rectangle); a cover, a clip or an overlap reaching further in is still met.
      const y = (rect.top + rect.bottom) / 2, inset = Math.min(2, rect.width / 4);
      for (const x of [(rect.left + rect.right) / 2, rect.left + inset, rect.right - inset]) {
        if (!inside(element, topAt(x, y))) { met = false; break; }
      }
      if (!met) break;
    }
    return { box: { x: left, y: top, width: right - left, height: bottom - top }, inView, hitTest: met, uncovered: met };
  };
  // Where each answer value stands: the deepest elements whose whole text is
  // the value (document and open shadow trees), in document order.
  const answers = (Array.isArray(input.answers) ? input.answers : []).filter(value => typeof value === 'string').slice(0, 12).map(norm);
  const wanted = new Set(answers.filter(Boolean)), found = new Map([...wanted].map(value => [value, []]));
  // CERT9-d-5: the walk's own caps, named when one stops it (a stop is no measurement: the read is incomplete and no
  // proof is asked). Open shadow roots: 2,048 (was 200; a measured results page held 159 to over 200 open roots
  // between loads, one per small component). The walk stays bounded by its 60,000 elements and its time.
  const WALK_ROOTS = 2048;
  let walked = 0, walkComplete = true, walkStop = null;
  if (wanted.size) {
    const roots = [document], walkAllowed = projectionLeft(), walkStarted = performance.now();
    for (let index = 0; index < roots.length && walkComplete; index++) {
      const walker = document.createTreeWalker(roots[index], NodeFilter.SHOW_ELEMENT);
      for (let element = walker.nextNode(); element; element = walker.nextNode()) {
        if (performance.now() - walkStarted >= walkAllowed) { walkComplete = false; walkStop = 'answer_walk_time'; out('projection read', 'answer walk'); break; }
        if (++walked > 60000) { walkComplete = false; walkStop = 'answer_walk_nodes'; break; }
        if (element.shadowRoot) { if (roots.length >= WALK_ROOTS) { walkComplete = false; walkStop = 'answer_walk_roots'; break; } roots.push(element.shadowRoot); }
        if (/^(script|style|noscript|template)$/u.test(element.localName)) continue;
        // Only an element that holds text of its own can be the deepest holder.
        let own = false;
        for (let child = element.firstChild; child; child = child.nextSibling) if (child.nodeType === 3 && /\S/u.test(child.nodeValue)) { own = true; break; }
        const control = element.matches('input,select,textarea');
        if (!own && !control) continue;
        const value = norm(control ? element.value : element.textContent);
        if (!wanted.has(value)) continue;
        found.get(value).push(element);
      }
    }
  }
  // CERT8 (the director's ruling DR-123 P1): a value the walk found nowhere may stand as the whole text of a list
  // member's title node whose text sits in its children; the reader names those title nodes (only for such a value,
  // so a value the walk found is measured exactly as before).
  const unfound = walkComplete ? [...wanted].filter(value => !found.get(value).length) : [];
  if (unfound.length) {
    const titled = reader({ ...context, mode: 'titles', values: unfound });
    for (const row of Array.isArray(titled?.nodes) ? titled.nodes : []) if (found.has(row.value) && !found.get(row.value).includes(row.node)) found.get(row.value).push(row.node);
  }
  const selected = selectOccurrences(found, __APC_TASK_PROOF_OCCURRENCE_LIMITS__);
  // Past the bound nothing is measured: the read is incomplete and no proof is asked.
  if (!selected.complete) walkComplete = false;
  for (const [value, nodes] of selected.kept) found.set(value, selected.complete ? nodes : []);
  if (!walkComplete) capsHit.push(walkStop ?? 'answer_occurrences');
  const measuredNodes = [], receipts = [];
  for (const value of answers) for (const element of found.get(value) ?? []) {
    if (measuredNodes.some(row => row.node === element)) continue;
    const occurrence = { node: element, rawValue: value, ...displayOf(element) };
    measuredNodes.push(occurrence);
    const receipt = reader({ ...context, mode: 'receipt', node: element, evidence: occurrence });
    receipts.push(receipt);
  }
  // Constraint sources displayed in this same evaluation (the search control,
  // a results summary, headings, current navigation, entity fields).
  const listed = reader({ ...context, mode: 'sources' });
  let sourcesComplete = listed?.complete === true;
  for (const source of Array.isArray(listed?.nodes) ? listed.nodes : []) {
    if (measuredNodes.some(row => row.node === source.node)) continue;
    let seen = null;
    try { seen = displayOf(source.node); } catch { seen = null; }
    if (seen === null) { sourcesComplete = false; continue; }
    if (!(seen.inView && seen.uncovered)) continue;
    const receipt = reader({ ...context, mode: 'receipt', node: source.node, evidence: seen });
    if (receipt?.available === true) receipts.push({ ...receipt, sourceKind: source.kind });
  }
  const keys = reader({ ...context, mode: 'keys', measuredNodes });
  const layers = Array.isArray(input.layers) ? input.layers : [];
  let guardRead = null;
  const guardStarted = performance.now(), guardAllowed = Math.max(0, Math.min(guardWalkMs, totalLeft()));
  try { guardRead = guardReader({ wallRules: guardRules, layers, context, budgetMs: guardAllowed }); } catch { guardRead = null; }
  guardSpent = performance.now() - guardStarted;
  if (guardRead?.timedOut === true) out('guard walk', 'guard walk');
  // Observable negatives permit the projection; the certificate also needs the native root inventory (the host joins it).
  const guardsAdmit = guardRead?.complete === true && guardRead.rootCoverage?.knownOpaque !== true
    && Object.values(guardRead.observableDomGuardFacts ?? { unknown: null }).every(value => value === false);
  const projection = guardsAdmit && walkComplete
    ? reader({ ...context, mode: 'full', wire: true, measuredNodes }) : null;
  return { ...keys, complete: keys.complete === true && walkComplete,
    availability: { ...keys.availability, unknown: keys.availability?.unknown === true || !walkComplete, ...(capsHit.length ? { capsHit: [...(keys.availability?.capsHit ?? []), ...capsHit] } : {}) },
    receipts, answerNodes: measuredNodes.length, sourcesComplete,
    runtimeFacts: guardRead?.runtimeFacts ?? null, runtimeFactsComplete: guardRead?.runtimeFactsComplete === true,
    observableDomGuardFacts: guardRead?.observableDomGuardFacts ?? null,
    observableDomGuardCoverage: guardRead?.observableDomGuardCoverage ?? null, guardRootCoverage: guardRead?.rootCoverage ?? null,
    runtimeFactsReason: guardRead?.reason ?? null,
    // Which stage ran out of its time (null: none), and what each took: the host joins this to its own ceiling.
    budget: { stage: ranOut, part: ranOutPart, guardWalkMs: guardSpent, projectionMs: performance.now() - started - guardSpent,
      allowed: { totalMs, guardWalkMs, projectionMs } },
    // What the evaluation covered (counts only; private).
    covered: { answerWalk: walked, answerOutside: selected.outside, answerMeasured: selected.measured, guardWalk: guardRead?.walked ?? null, sources: listed?.counts ?? null, receipts: receipts.length },
    view: { width: W, height: H }, projection, readMs: performance.now() - started };
}

export const taskProofReadInDocument = composeSecretPageFunction(pageFunctionOfText(`${taskProofReadInDocumentSource.toString()
  .replace('__APC_TASK_PROOF_WALL_RULES__', () => JSON.stringify(wallProbeArgs()))
  .replace('__APC_TASK_PROOF_GUARDS__', () => `(${taskProofGuardsInDocument})`)
  .replace('__APC_TASK_PROOF_READER__', () => `(${taskProofProjectionInPage})`)
  .replace('__APC_TASK_PROOF_OCCURRENCES__', () => `(${selectAnswerOccurrences})`)
  .replace('__APC_TASK_PROOF_OCCURRENCE_LIMITS__', () => JSON.stringify(TASK_PROOF_ANSWER_OCCURRENCE_LIMITS))}`));
