// One element classifier shared by tasklook and the gated task-proof reader.
// Inputs are existing isolated-world evidence; no page writes or driver calls.
import { pageFunctionOfText } from './page-function-text.mjs';
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';

export function taskGuardSignals(element, { visible, role, member, words, shown, document,
  wallRules, wallChallenge, wallBlock, wallDemand }) {
  let wall = null;
  if (visible && !member && (element.matches('h1') || ['heading', 'status', 'alert', 'dialog'].includes(role))) {
    const local = ['status', 'alert', 'dialog'].includes(role);
    const root = local ? element : document.body;
    const message = words(root);
    const applicationForm = [...root.querySelectorAll('form[action],textarea,input[type="text"]')].some(shown);
    if (!applicationForm && message.length > 0 && message.length < wallRules.maxChars) {
      const scanned = message.slice(0, wallRules.scanChars);
      const kind = wallChallenge.test(scanned) ? 'challenge' : wallBlock.test(scanned) ? 'block' : null;
      if (kind) wall = { kind, demand: kind === 'challenge' && wallDemand.test(scanned), words: message.slice(0, 600) };
    }
  }
  const busy = visible && (element.getAttribute('aria-busy') === 'true'
    || (['status', 'alert'].includes(role) && /\b(loading|searching|please wait|updating|processing)\b/iu.test(words(element)))
    || (element.children.length === 0
      && (element.shadowRoot || element.matches('canvas,slot,input,textarea,select')
        || /\b(?:loading|searching|updating|processing)\b/iu.test([element.textContent, element.getAttribute('aria-label'), element.getAttribute('alt'), element.getAttribute('title')].join(' ')))
      && /^(?:loading|searching|updating|processing)(?:\s+(?:results|products|items|data))?(?:\s*[,;:]?\s*please wait)?[.!…\s]*$/iu.test(words(element))));
  const blocking = visible && (element.getAttribute('aria-modal') === 'true' || element.localName === 'dialog' && element.open);
  return { busy: Boolean(busy), blocking: Boolean(blocking), wall };
}

export function taskGuardRole(element, roles = null) {
  if (typeof roles?.getAriaRole === 'function') return roles.getAriaRole(element) ?? '';
  // The overlay reader need not have installed the optional ARIA engine.
  // Only roles consumed by these guards matter. Considering every explicit
  // guard token is conservative even when an earlier role token overrides it.
  const stated = String(element.getAttribute('role') ?? '').toLowerCase().split(/\s+/u);
  for (const role of ['status', 'alert', 'dialog', 'heading']) if (stated.includes(role)) return role;
  if (/^h[1-6]$/u.test(element.localName)) return 'heading';
  if (element.localName === 'output') return 'status';
  if (element.localName === 'dialog') return 'dialog';
  return '';
}

export function taskGuardRootCoverage(context = {}) {
  const root = context.rootPresence;
  // A user-agent root is the browser's own control rendering (its state is the
  // host element's IDL state), never an author-hidden wall or layer.
  // CERT r3: a frame element is not an unread root of this document. The reader states each one as a frame
  // fact (rendered or not, and the projection entities that contain it) and the proof core derives from the
  // obligations whether it is related; a related frame refuses there, naming the frame.
  const knownOpaque = Array.isArray(root?.hosts) && root.hosts.some(host => host?.rootType !== 'open' && host?.rootType !== 'user-agent');
  const bound = root?.available === true && root.complete === true && root.certificationEligible === true
    && root.cached !== true && root.throttled !== true && root.scanFailure === false
    && Array.isArray(root.capsHit) && root.capsHit.length === 0 && Array.isArray(root.hosts) && Array.isArray(root.frames)
    && typeof context.pageId === 'string' && root.pageId === context.pageId
    && Number.isSafeInteger(context.documentGeneration) && root.documentGeneration === context.documentGeneration
    && Number.isSafeInteger(context.measurementSequence) && root.measurementSequence === context.measurementSequence
    && typeof context.revisionBefore?.url === 'string' && root.url === context.revisionBefore.url;
  return { scope: 'all-document-roots', complete: bound && !knownOpaque, knownOpaque: Boolean(knownOpaque),
    reason: knownOpaque ? 'unread-root' : bound ? null : 'same-measurement-root-certification-unavailable' };
}

// CERT r4 (director's ruling, set from real-page measurement): the guard walk's own time, in milliseconds.
// An operational bound: a walk that does not end inside it states no guard fact at all (reason time_cap and
// timedOut), never a partial negative. The page function below carries the same number as a literal (it is
// serialized into the page's isolated world and can import nothing); tests/task-done-cert-r4-budgets pins the two.
export const TASK_GUARD_WALK_BUDGET_MS = 400;

function taskProofGuardsInDocumentSource({ wallRules, layers = [], budgetMs = 400, context = {} } = {}) {
  const rootCoverage = (__APC_TASK_GUARD_ROOT_COVERAGE__)(context);
  const coverage = complete => ({ scope: 'document-and-open-shadow-roots', complete });
  // What the walk covered (counts only; private): elements visited and open roots entered.
  const walked = { visited: 0, roots: 1 };
  const unavailable = () => ({ busy: null, wall: null, blocking: null });
  // timedOut: the walk's time ran out (as opposed to a count cap, an unread layer source or a read error).
  const unknown = (reason, timedOut = false) => ({ complete: false, reason, timedOut, walked, runtimeFacts: unavailable(), runtimeFactsComplete: false,
    observableDomGuardFacts: unavailable(), observableDomGuardCoverage: coverage(false), rootCoverage });
  const roles = globalThis.__apcAriaEngine?.roleUtils;
  if (!wallRules || !Array.isArray(layers) || !layers.length
    || layers.some(layer => layer?.complete !== true || typeof layer.blocking !== 'boolean')) return unknown('layer_source_incomplete');
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const classify = __APC_TASK_GUARD_SIGNALS__;
  const roleOf = __APC_TASK_GUARD_ROLE__;
  const started = performance.now(), budget = Math.max(0, Math.min(400, Number.isFinite(budgetMs) ? budgetMs : 400));
  const late = () => performance.now() - started >= budget;
  const textBudget = { until: Date.now() + budget, visits: 100000, styles: 80000 };
  const up = element => element?.parentElement ?? element?.getRootNode?.()?.host ?? null;
  const styles = new Map(), shownCache = new Map(), wordCache = new Map();
  const shown = element => {
    if (!element) return false;
    if (shownCache.has(element)) return shownCache.get(element);
    let visible = element.getClientRects().length > 0;
    for (let at = element; visible && at; at = up(at)) {
      if (at.hidden || at.getAttribute('aria-hidden') === 'true') { visible = false; break; }
      if (!styles.has(at)) { const style = getComputedStyle(at); styles.set(at, { display: style.display, visibility: style.visibility, opacity: style.opacity }); }
      const style = styles.get(at);
      if (style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse' || style.opacity === '0') visible = false;
    }
    visible &&= typeof element.checkVisibility !== 'function' || element.checkVisibility({ visibilityProperty: true, opacityProperty: true });
    shownCache.set(element, visible); return visible;
  };
  const words = element => {
    if (!wordCache.has(element)) wordCache.set(element, String(secret.redact(element, { rendered: shown(element), separate: true, budget: textBudget }))
      .normalize('NFKC').replace(/\s+/gu, ' ').trim());
    return wordCache.get(element);
  };
  const wallChallenge = new RegExp(wallRules.challengeSource, wallRules.flags);
  const wallBlock = new RegExp(wallRules.blockSource, wallRules.flags);
  const wallDemand = new RegExp(wallRules.demandSource, wallRules.flags);
  const runtimeFacts = { busy: false, wall: false,
    blocking: layers.some(layer => layer.blocking === true) };
  const roots = [document]; let visited = 0;
  const textAllowed = { visits: textBudget.visits, styles: textBudget.styles };
  roles?.beginAriaCaches?.();
  try {
    for (let rootIndex = 0; rootIndex < roots.length; rootIndex++) {
      const walker = document.createTreeWalker(roots[rootIndex], NodeFilter.SHOW_ELEMENT);
      for (let element = walker.nextNode(); element; element = walker.nextNode()) {
        walked.visited = visited + 1; walked.roots = roots.length;
        if (late()) return unknown('time_cap', true);
        if (++visited > 60000) return unknown('element_cap');
        // CERT9-d-5: 2,048 open roots (was 200), as the proof read's answer walk; bounded by 60,000 elements and time.
        if (element.shadowRoot) { if (roots.length >= 2048) return unknown('root_cap'); roots.push(element.shadowRoot); }
        // A frame element is walked as the element it is. Its child document is not read here: the projection
        // states the element as a frame fact and the proof core decides whether an unread frame is related.
        if (/^(script|style|noscript|template)$/u.test(element.localName)) continue;
        const signals = classify(element, { visible: shown(element), role: roleOf(element, roles),
          // Whole-document negatives are deliberately unscoped: every visible
          // blocker counts, including ones outside the proposed answer list.
          member: false, words, shown, document, wallRules, wallChallenge, wallBlock, wallDemand });
        runtimeFacts.busy ||= signals.busy; runtimeFacts.wall ||= signals.wall !== null; runtimeFacts.blocking ||= signals.blocking;
        walked.textVisits = textAllowed.visits - textBudget.visits; walked.textStyles = textAllowed.styles - textBudget.styles;
        if (late() || Date.now() >= textBudget.until) return unknown('time_cap', true);
        if (textBudget.visits <= 0 || textBudget.styles <= 0) return unknown('text_cap');
      }
    }
    // A DOM walk cannot establish absence inside inaccessible roots. Keep its
    // measured facts available for raw projection collection, while global
    // certification guards require the independently bound native root facts.
    return late() ? unknown('time_cap', true) : { complete: true, timedOut: false, walked,
      observableDomGuardFacts: runtimeFacts, observableDomGuardCoverage: coverage(true), rootCoverage,
      runtimeFacts: rootCoverage.complete ? runtimeFacts : unavailable(), runtimeFactsComplete: rootCoverage.complete, reason: null };
  } catch { return unknown('guard_read_error'); }
  finally { roles?.endAriaCaches?.(); }
}

export const taskProofGuardsInDocument = composeSecretPageFunction(pageFunctionOfText(`${taskProofGuardsInDocumentSource.toString()
  .replace('__APC_TASK_GUARD_SIGNALS__', () => `(${taskGuardSignals})`)
  .replace('__APC_TASK_GUARD_ROOT_COVERAGE__', () => `(${taskGuardRootCoverage})`)
  .replace('__APC_TASK_GUARD_ROLE__', () => `(${taskGuardRole})`)}`));
