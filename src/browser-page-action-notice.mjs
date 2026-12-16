import { getDomain } from 'tldts'; import { widgetNotice } from './pure/widget-notice.mjs';
import { openShadowQuery } from './browser-page-open-roots.mjs';
import { noticeClipBox } from './pure/notice-clip.mjs';
import { NOTICE_CANDIDATE_SELECTORS } from './browser-page-notice-selectors.mjs';
import { secretDisplayContractSource } from './browser-kernel-surface-model.mjs';
import { ACTION_NOTICE_RULES, actionBackoff, actionEffect, actionExecuted, actionProgress, actionRateVerdict, actionNoticeText, boundedNotice, classifyActionNotice, toggleFamily } from './pure/action-notice.mjs';

// Drag verdicts consume only final-present text absent from the initial
// notice messages. These helpers are serialized into the isolated readers.
export function freshDragNoticeText(value, previous) {
  const lines = text => `${text ?? ''}`.split(/\r?\n|\s+[·•|]\s+/u)
    .map(line => line.trim()).filter(Boolean);
  const key = line => line.normalize('NFKC').replace(/\s+/gu, ' ');
  const old = new Set(previous.flatMap(lines).map(key));
  // Compare normalized keys, but redact the original value bytes.
  return lines(value).filter(line => !old.has(key(line))).join('\n');
}
// DRAGFX23 D2: 'locked' refuses a drag; it lives here so DEADEND23B's shared widget refusal stays main's.
export const dragNoticeRefusal = new Function('feedback', 'names = []', `
  const omitted = new Set(names.flatMap(value => String(value).normalize('NFKC').toLowerCase().match(/[\\p{L}\\p{N}]+/gu) ?? []));
  const remaining = String(feedback).normalize('NFKC').replace(/[\\p{L}\\p{N}]+/gu, word => omitted.has(word.toLowerCase()) ? '' : word);
  if (/[\\p{L}\\p{N}]/u.test(remaining)) feedback = remaining;
  return (${widgetNotice})({ op: 'refusal', text: feedback }).refused === true
  || ${JSON.stringify(ACTION_NOTICE_RULES.ratePatterns)}.some(pattern => new RegExp(pattern, 'iu').test(feedback))
  || /\\btoo many\\b/iu.test(feedback) || /\\blocked\\b/iu.test(feedback);`);

export const NOTICE_ACTS = new Set(['clickPhrase', 'click', 'fill', 'check', 'press', 'submit', 'send', 'upload',
  'dispatch', 'drag', 'hover', 'scroll', 'dismiss', 'dismissConsent', 'refine', 'search', 'advance']);
export const NOTICE_WRITES = new Set([...NOTICE_ACTS].filter(op => !['hover', 'scroll'].includes(op)));

// K3e: the players on the page, found from their media: a media element's
// own semantic group a few levels up (figure, section, group, region,
// application), else its wrapper's wrapper — never a landmark (body, main,
// article, form, dialog). A live region is player text only inside one.
// Kept outside the shared visible/name readers: only act feedback uses it.
function mediaPlayersSource(doc, rules) {
  const players = [];
  for (const media of [...doc.querySelectorAll(rules.mediaElementsSelector)].slice(0, 8)) {
    let player = null;
    for (let at = media.parentElement, depth = 0; at && depth < rules.mediaGroupLevels; at = at.parentElement, depth += 1) {
      if (at.matches(rules.mediaBoundarySelector)) break;
      if (at.matches(rules.mediaContainerSelector)) { player = at; break; }
    }
    const wrapper = media.parentElement, outer = wrapper?.parentElement;
    player ??= outer && !outer.matches(rules.mediaBoundarySelector) ? outer
      : wrapper && !wrapper.matches(rules.mediaBoundarySelector) ? wrapper : null;
    if (player) players.push(player);
  }
  return players;
}
function mediaNoticeContextSource(node, rules, players) {
  return Boolean(node?.matches?.(rules.mediaLiveSelector) && players.some(player => player !== node && player.contains(node)));
}

export const mediaNoticeContext = new Function('node', `const rules = ${JSON.stringify(ACTION_NOTICE_RULES)};
  return (${mediaNoticeContextSource})(node, rules, (${mediaPlayersSource})(node.ownerDocument, rules));`);

// This reads no general page text of its own. It removes only the whole
// live-region lines attributable to a player from an action's existing
// masked snapshot. A regular read still includes the captions and clocks.
// A page with no player (the common case) costs one media query.
function actionFeedbackTextInDocumentSource(value) {
  const rules = __APC_FEEDBACK_RULES__;
  const normalize = text => `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const omitted = new Map();
  const players = __APC_FEEDBACK_PLAYERS__(document, rules);
  if (!players.length) return value;
  for (const node of __APC_FEEDBACK_ROOTS__(document).all(rules.mediaLiveSelector, 512)) {
    if (!__APC_FEEDBACK_MEDIA__(node, rules, players) || `${node.getAttribute('role') ?? ''}`.split(/\s+/u).includes('alert')
      || typeof node.checkVisibility === 'function' && !node.checkVisibility()) continue;
    for (const line of `${node.innerText ?? node.textContent ?? ''}`.slice(0, 131_072).split(/\r?\n/u)) {
      const words = normalize(line);
      if (words) omitted.set(words, (omitted.get(words) ?? 0) + 1);
    }
  }
  // The clock shape is dropped only on a page that has a player.
  const counter = new RegExp(rules.mediaCounterPattern, 'u');
  const lines = `${value ?? ''}`.split('\n');
  const kept = lines.filter(line => {
    const words = normalize(line);
    if (counter.test(words)) return false;
    const count = omitted.get(words) ?? 0;
    if (count > 0) omitted.set(words, count - 1);
    return count === 0;
  });
  return kept.length === lines.length ? value : kept.join('\n');
}
export const actionFeedbackTextInDocument = new Function(`return ${actionFeedbackTextInDocumentSource.toString()
  .replace('__APC_FEEDBACK_RULES__', JSON.stringify(ACTION_NOTICE_RULES))
  .replace('__APC_FEEDBACK_ROOTS__', `(${openShadowQuery})`)
  .replace('__APC_FEEDBACK_PLAYERS__', `(${mediaPlayersSource})`)
  .replace('__APC_FEEDBACK_MEDIA__', `(${mediaNoticeContextSource})`)};`)();

// Runs in a document, in its reader's world. Nothing is sent to the page or
// persisted. Retain transient feedback through the caller's existing settle.
function noticeInDocument({ op, key, requestedValue, act, requestedLabel = null, withheld = false, ownerGesture = null, nextDocument = false, dragEvidence = null, dragBoxes = null }) {
  if (op === 'begin' && dragBoxes) {
    const contact = dragEvidence.contacts(dragBoxes);
    try { noticeInDocument({ op, key, act, withheld, dragEvidence }); } catch {}
    return contact;
  }
  const store = globalThis.__apcActionNotices ??= new Map();
  let held = store.get(key);
  if (op === 'mark') return held ? { doc: performance.timeOrigin, frameUrl: location.href,
    gesture: held.gestures.length > 0, gestures: held.gestures } : null;
  if (op !== 'begin') {
    if (op === 'cancel' && !held) return null;
    const missing = !held;
    if (!held) {
      // A navigation destroys the old isolated-world store. Read the new
      // document once, with the same masks, without treating it as a gesture.
      noticeInDocument({ op: 'begin', key, act, requestedValue, requestedLabel, nextDocument: true });
      held = store.get(key);
    }
    held.take(held.observers.flatMap(observer => observer.takeRecords?.() ?? []), missing);
    const facts = held.facts();
    held.observers.forEach(observer => observer.disconnect());
    clearTimeout(held.timer);
    held.events.forEach(([target, type, callback, capture]) => target.removeEventListener(type, callback, capture));
    store.delete(key);
    if (op === 'cancel') return null;
    const after = held.resolve();
    return { notices: withheld && held.act !== 'drag' ? [] : held.notices, facts: withheld ? [] : facts, before: withheld ? null : held.before,
      ...(held.act === 'drag' ? { changed: held.noticeChanged, refused: held.noticeRefused, shownNotices: held.shownNotices } : {}),
      after: withheld ? null : after ? held.read(after) : null,
      target: held.targetNow(), ...(missing ? { missing: true } : {}), doc: performance.timeOrigin,
      frameUrl: location.href, gesture: held.gestures.length > 0, gestures: held.gestures };
  }
  const deep = __APC_NOTICE_ROOTS__(document);
  const secret = __APC_NOTICE_SECRET__();
  // DRAGFX23 D3/D12: the same redactor masks every bounded reply read.
  // Raw painted fragments and source ownership stay in this isolated closure.
  let dragContext = dragEvidence?.noticeContext, textBound;
  const resetTextBound = () => { textBound = { visits: 2_000, chars: 16_384, until: Date.now() + 40 }; };
  resetTextBound();
  const dragText = (node, value = null, attribute = value !== null) => withheld ? '[masked]' : secret.redactBounded(node, {
    rendered: node.isConnected !== false && typeof node.innerText === 'string',
    ...(value !== null ? { text: value } : {}), attribute, context: true, bound: textBound,
  });
  const mediaLive = new WeakSet();
  // K3e's grouping rules are unchanged. Discover media once, then maintain
  // that inventory from mutated subtrees instead of rescanning the document.
  let players = null;
  const mediaNodes = new Set(document.querySelectorAll(__APC_NOTICE_RULES__.mediaElementsSelector));
  const playerDocument = { querySelectorAll: () => [...mediaNodes].filter(node => node.isConnected !== false) };
  const inPlayer = node => __APC_NOTICE_MEDIA__(node, __APC_NOTICE_RULES__, players ??= __APC_NOTICE_PLAYERS__(playerDocument, __APC_NOTICE_RULES__));
  // DEADEND23B L1: the live and toast candidate sets are shared with D6 (browser-page-notice-selectors.mjs); N2 adds the modal layers.
  const noticeSelectors = __APC_NOTICE_SELECTORS__;
  const selectors = `[role~="alertdialog"], dialog[open], [aria-modal="true"], ${noticeSelectors.all}`
    + (act === 'drag' ? ', [role~="log"]' : '');
  // D17g: announced holders, whose newly written text a screen reader reads even when it is visually hidden.
  const announcedSelector = `${noticeSelectors.live}, [role~="log"]`;
  // N4: one allowance covers every region in a scan/take. Style snapshots
  // live only for that scan; no geometry survives to the next decision.
  let geometry, taking = false, fragmentCache = new WeakMap();
  const startGeometry = () => { geometry = { left: 8192, exhausted: false, styles: new WeakMap() }; fragmentCache = new WeakMap(); };
  startGeometry();
  const spend = () => { if (geometry.left-- > 0) return true; geometry.exhausted = true; return false; };
  const styleOf = node => {
    if (geometry.styles.has(node)) return geometry.styles.get(node);
    if (!spend()) return { display: 'none', visibility: 'hidden' };
    const style = getComputedStyle(node); geometry.styles.set(node, style); return style;
  };
  const norm = value => `${value ?? ''}`.replace(/\s+/gu, ' ').trim().slice(0, 2048);
  const text = (node, rendered = node.isConnected !== false && typeof node.innerText === 'string') => norm(act === 'drag' ? dragText(node)
    : node.getAttribute('aria-label') ? secret.redactLabelled(node.getAttribute('aria-label')) : secret.redact(node, { rendered }));
  const up = node => node.parentElement ?? node.getRootNode?.().host ?? null;
  const visible = node => node.isConnected !== false && node.getClientRects().length > 0 && styleOf(node).visibility !== 'hidden';
  const cssVisible = node => {
    for (let current = node; current?.nodeType === 1; current = up(current)) {
      const style = styleOf(current);
      if (current.hasAttribute('hidden') || ['TEMPLATE', 'SCRIPT', 'STYLE'].includes(current.tagName)
        || style.display === 'none' || ['hidden', 'collapse'].includes(style.visibility) || style.contentVisibility === 'hidden'
        || style.opacity !== undefined && style.opacity !== '' && Number(style.opacity) === 0) return false;
    }
    return node.isConnected !== false;
  };
  // D17h: a fragment assistive technology reads in an announced holder — no hidden, display:none, visibility:hidden,
  // content-visibility:hidden, aria-hidden or inert ancestor (N1). Opacity and clipping hide nothing from a screen reader.
  const heard = (parent, holder) => {
    if (!holder.matches?.(announcedSelector) || parent.isConnected === false) return false;
    for (let at = parent; at?.nodeType === 1; at = up(at)) {
      const style = styleOf(at);
      if (at.hasAttribute('hidden') || ['TEMPLATE', 'SCRIPT', 'STYLE'].includes(at.tagName) || style.display === 'none'
        || ['hidden', 'collapse'].includes(style.visibility) || style.contentVisibility === 'hidden'
        || at.getAttribute('aria-hidden') === 'true' || at.hasAttribute('inert')) return false;
    }
    return true;
  };
  const rangeRects = node => {
    if (!document.createRange) return null; // legacy browser-free samples have no Range API
    try { if (!spend()) return []; const range = document.createRange(); range.selectNodeContents(node); return [...range.getClientRects()]; }
    catch { return []; }
  };
  const clipBox = __APC_NOTICE_CLIP__;
  const paintBounds = (node, rect) => {
    let left = Math.max(0, rect.left), top = Math.max(0, rect.top);
    let right = Math.min(globalThis.innerWidth ?? document.defaultView?.innerWidth ?? Infinity, rect.right);
    let bottom = Math.min(globalThis.innerHeight ?? document.defaultView?.innerHeight ?? Infinity, rect.bottom);
    const shapes = [];
    // D15f: a fixed/absolute notice can escape an intervening scrollport.
    // Keep main's fragment geometry and clip shapes; only overflow follows
    // the containing-block chain for the drag reader.
    let positioned = null;
    const fixedBlock = css => ['transform', 'perspective', 'filter', 'backdropFilter'].some(name => css[name] && css[name] !== 'none')
      || /(?:^|\s)(?:layout|paint|strict|content)(?:\s|$)/u.test(css.contain ?? '')
      || (css.willChange ?? '').split(',').some(value => ['transform', 'perspective', 'filter', 'backdrop-filter', 'contain'].includes(value.trim()));
    for (let at = node; at?.nodeType === 1; at = up(at)) {
      const css = styleOf(at), box = at.getBoundingClientRect?.();
      const overflowApplies = act !== 'drag' || !positioned || fixedBlock(css)
        || positioned === 'absolute' && css.position && css.position !== 'static';
      // clip and clip-path can coexist; intersect both, at every ancestor.
      for (const clipped of [clipBox({ clip: css.clip }, box), clipBox({ clipPath: css.clipPath }, box),
        clipBox({ borderRadius: css.borderRadius, borderTopLeftRadius: css.borderTopLeftRadius,
          borderTopRightRadius: css.borderTopRightRadius, borderBottomRightRadius: css.borderBottomRightRadius,
          borderBottomLeftRadius: css.borderBottomLeftRadius, overflowX: overflowApplies ? css.overflowX ?? css.overflow : 'visible',
          overflowY: overflowApplies ? css.overflowY ?? css.overflow : 'visible' }, box)]) {
        if (!clipped) continue;
        left = Math.max(left, clipped.left); right = Math.min(right, clipped.right);
        top = Math.max(top, clipped.top); bottom = Math.min(bottom, clipped.bottom);
        if (clipped.containsRect) shapes.push(clipped);
      }
      if (overflowApplies && box && ['hidden', 'clip', 'auto', 'scroll'].includes(css.overflowX ?? css.overflow)) {
        left = Math.max(left, box.left); right = Math.min(right, box.right);
      }
      if (overflowApplies && box && ['hidden', 'clip', 'auto', 'scroll'].includes(css.overflowY ?? css.overflow)) {
        top = Math.max(top, box.top); bottom = Math.min(bottom, box.bottom);
      }
      if (overflowApplies) positioned = ['absolute', 'fixed'].includes(css.position) ? css.position : null;
    }
    return { left, top, right, bottom, shapes };
  };
  const painted = (node, rects = null, fullWidth = false) => {
    if (!cssVisible(node)) return false;
    const style = styleOf(node);
    if (style.display !== 'contents' && typeof node.checkVisibility === 'function'
      && !node.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true, contentVisibilityAuto: true })) return false;
    const boxes = rects ?? (style.display === 'contents' ? rangeRects(node) : [...node.getClientRects()]);
    return (boxes ?? []).some(rect => {
      if (!Number.isFinite(rect.width)) return true;
      const { left, top, right, bottom, shapes } = paintBounds(node, rect);
      return right - left > 1 && bottom - top > 1 && (!fullWidth || left <= rect.left && right >= rect.right
        && shapes.every(shape => shape.containsRect({ left, top, right, bottom })));
    });
  };
  const privateSource = node => {
    for (let at = node; at?.nodeType === 1; at = up(at)) {
      const kind = secret.classify(at);
      if (secret.explicit(at) || kind && (kind.wholeValue || at.hasAttribute('aria-labelledby'))) return true;
    }
    return false;
  };
  // Composition is shared only within this scan. Every candidate is rebuilt
  // after mutations and at take, including siblings whose layout may wrap.
  const writtenFragments = new WeakMap();
  const invalidate = (node, subtree = false) => {
    if (!node) return;
    if (subtree) {
      const todo = [node];
      for (let visits = 0; todo.length && visits < 100_000; visits++) {
        const at = todo.pop(); fragmentCache.delete(at); todo.push(...(at.childNodes ?? []));
      }
    }
    for (let at = node; at; at = at.nodeType === 3 ? at.parentNode : up(at)) fragmentCache.delete(at);
  };
  const writeFragments = (node, holders) => {
    const todo = [node];
    for (let visits = 0; todo.length && visits < 100_000; visits++) {
      const at = todo.pop();
      if (at.nodeType === 3) {
        const regions = writtenFragments.get(at) ?? new Set();
        for (const holder of holders) regions.add(holder);
        writtenFragments.set(at, regions);
      }
      else todo.push(...(at.childNodes ?? []));
    }
  };
  // D17h: text nodes a mutation wrote after the drag's press (changed or inserted, in any holder); unchanged text never is.
  const dragWritten = new WeakSet();
  const markDragWritten = node => {
    const todo = [node];
    for (let visits = 0; todo.length && visits < 100_000; visits++) {
      const at = todo.pop();
      if (at.nodeType === 3) dragWritten.add(at); else todo.push(...(at.childNodes ?? []));
    }
  };
  const pendingStyle = node => {
    let fading = false;
    for (let at = node; at?.nodeType === 1; at = up(at)) {
      const css = styleOf(at);
      if (at.isConnected === false || at.hasAttribute('hidden') || ['TEMPLATE', 'SCRIPT', 'STYLE'].includes(at.tagName)
        || css.display === 'none' || ['hidden', 'collapse'].includes(css.visibility) || css.contentVisibility === 'hidden') return false;
      // An opacity transition can paint without another mutation. Resolved
      // clipping/offscreen geometry stays decided until layout is invalidated.
      fading ||= css.opacity !== undefined && css.opacity !== '' && Number(css.opacity) < 1;
    }
    return fading && !hiddenShape(node);
  };
  const lineText = (node, parent, value) => {
    const boxes = rangeRects(node);
    if (boxes === null) return { shown: painted(parent) ? value : '', partial: false };
    if (!boxes.length) return { shown: '', partial: false };
    if (boxes.every(box => painted(parent, [box], true))) return { shown: value, partial: false };
    if (!boxes.some(box => painted(parent, [box]))) return { shown: '', partial: false };
    try {
      const range = document.createRange();
      if (!range.setStart || !range.setEnd || boxes.length > 128) return { shown: '', partial: true };
      const rects = (start, end) => {
        if (!spend()) throw new Error('geometry budget');
        range.setStart(node, start); range.setEnd(node, end);
        return [...range.getClientRects()];
      };
      const sameLine = (rect, box) => rect.top >= box.top && rect.bottom <= box.bottom
        && rect.left >= box.left && rect.right <= box.right;
      const boundary = (lo, hi, predicate) => {
        while (lo < hi) { const mid = Math.floor((lo + hi) / 2); if (predicate(mid)) hi = mid; else lo = mid + 1; }
        return lo;
      };
      const pieces = [];
      for (const box of boxes) {
        if (!painted(parent, [box])) continue;
        try {
          // Locate the offsets of this line from prefix/suffix Range boxes.
          // Then bisect only the clipped boundaries, accepting whole painted
          // spans. There is no character walk and no repeated idle line scan.
          const start = boundary(1, value.length, end => rects(0, end).some(rect => sameLine(rect, box))) - 1;
          const end = boundary(start, value.length, from => !rects(from, value.length).some(rect => sameLine(rect, box)));
          const line = rects(start, end);
          if (!line.length || line.some(rect => !sameLine(rect, box))) continue;
          if (line.every(rect => painted(parent, [rect], true))) { pieces.push([start, end]); continue; }
          const window = paintBounds(parent, box);
          // Shape corners and bidi/discontinuous ranges have no proven monotone
          // clipping boundary. Leave that fragment undetermined; never descend
          // through its characters in search of speculative visible pieces.
          if (window.shapes.some(shape => !shape.containsRect(window)) || line.length !== 1
            || /[\u0590-\u08FF\u202A-\u202E\u2066-\u2069]/u.test(value.slice(start, end))) continue;
          const edge = (from, to, side) => {
            const part = rects(from, to);
            if (part.length !== 1 || !sameLine(part[0], box)) throw new Error('ambiguous line offsets');
            return part[0][side];
          };
          let first = boundary(start, end - 1, from => edge(from, end, 'left') >= window.left);
          let last = boundary(first + 1, end, to => edge(first, to, 'right') > window.right);
          if (edge(first, last, 'right') > window.right) last--;
          if (/[\uDC00-\uDFFF]/u.test(value[first] ?? '')) first++;
          if (/[\uDC00-\uDFFF]/u.test(value[last] ?? '')) last--;
          if (last > first && rects(first, last).every(rect => painted(parent, [rect], true))) pieces.push([first, last]);
        } catch (error) {
          if (geometry.exhausted) throw error;
          // An unmappable line cannot erase other, independently proven lines.
        }
      }
      let shown = '', previous = 0;
      for (const [start, end] of pieces.sort((a, b) => a[0] - b[0])) {
        if (start < previous) continue; // overlapping/bidi ranges cannot duplicate text
        shown += shown && start > previous && /\S/u.test(value.slice(previous, start)) ? '\n' : value.slice(previous, start).replace(/\S/gu, '');
        shown += value.slice(start, end); previous = end;
      }
      return { shown, partial: true };
    } catch { return { shown: '', partial: true }; }
  };
  const fragmentText = (node, holder = node, depth = 0, budget = { left: 4096 }) => {
    if (fragmentCache.get(node)?.has(holder)) return fragmentCache.get(node).get(holder);
    const result = { partial: false, shown: '', unrendered: '', raw: '', dragShown: '', dragDisplay: '', dragHeardMarked: '', dragHeard: '', dragRaw: '', pending: false, undetermined: false };
    if (act === 'drag' && dragContext?.owns(node)) return result;
    if (geometry.exhausted || depth > 32 || budget.left-- <= 0) return { ...result, undetermined: true };
    if (node.nodeType === 3) {
      const parent = node.parentElement ?? node.parentNode;
      if (!parent) return result;
      const value = (node.textContent ?? '').slice(0, 8192);
      const masked = privateSource(parent), safe = masked ? '[masked]' : value;
      result.raw = safe;
      const lines = lineText(node, parent, value);
      const spoken = writtenFragments.get(node)?.has(holder) && announced(parent, holder);
      result.partial = lines.partial;
      if (act === 'drag') {
        result.dragShown = lines.shown;
        // A clipped private fragment cannot borrow the whole value's bytes.
        result.dragDisplay = lines.shown ? dragText(parent, lines.shown, false) : '';
        // D17h: every fragment's text, heard or not, is the spoken baseline. Heard text is also composed with each
        // fragment written after the press marked (\u0000), so whole heard lines holding written text are compared.
        // Text as rendered and read (Sol 22): a newline is a line only where white-space preserves it; elsewhere it collapses.
        const css = styleOf(parent), keeps = css.whiteSpaceCollapse ? css.whiteSpaceCollapse !== 'collapse'
          : /^(?:pre|pre-wrap|pre-line|break-spaces)$/u.test(`${css.whiteSpace ?? ''}`);
        const rendered = keeps ? value : value.replace(/[ \t]*\r?\n[ \t]*/gu, ' ');
        result.dragRaw = rendered;
        if (heard(parent, holder)) {
          result.dragHeard = rendered;
          // Mark every piece the line splitter (freshDragNoticeText) can cut from a written value (Sol 21: pre-line text).
          const plain = rendered.replaceAll('\u0000', '');
          result.dragHeardMarked = dragWritten.has(node) ? `\u0000${plain.replace(/\r?\n|\s+[·•|]\s+/gu, cut => `${cut}\u0000`)}` : plain;
        }
      }
      result.shown = lines.shown ? masked ? '[masked]' : lines.shown : spoken ? safe : '';
      // Keep closed unrendered-template metadata for the original contracts,
      // but do not resurrect clipped-away lines of a partly painted node.
      if (!result.shown && !lines.partial) result.unrendered = safe;
      result.pending = Boolean(value && !spoken && (lines.partial || !lines.shown) && pendingStyle(parent));
    } else if (node.nodeType === 1) {
      if (!node.childNodes) { // Legacy browser-free element-only samples.
        result.raw = text(node, false);
        if (act === 'drag' && painted(node)) {
          result.dragShown = `${node.innerText ?? node.textContent ?? ''}`.slice(0, 8192);
          result.dragDisplay = dragText(node, result.dragShown, false);
        }
        result.shown = painted(node) ? result.raw : '';
        result.unrendered = result.shown ? '' : result.raw;
        result.pending = Boolean(result.unrendered && pendingStyle(node));
      } else {
        const css = styleOf(node);
        const block = !['inline', 'inline-block', 'inline-flex', 'inline-grid', 'contents', 'none', ''].includes(css.display ?? '');
        for (const child of node.childNodes) {
          const part = fragmentText(child, holder, depth + 1, budget);
          for (const key of ['shown', 'unrendered', 'raw', 'dragShown', 'dragDisplay', 'dragHeardMarked', 'dragHeard', 'dragRaw']) result[key] = (result[key] + part[key]).slice(0, 8192);
          result.partial ||= part.partial;
          result.pending ||= part.pending; result.undetermined ||= part.undetermined;
        }
        if (node.tagName === 'BR' && cssVisible(node)) result.shown = '\n';
        if (node.tagName === 'BR') result.raw = '\n';
        if (act === 'drag' && node.tagName === 'BR' && cssVisible(node)) result.dragShown = result.dragDisplay = '\n';
        if (act === 'drag' && node.tagName === 'BR') result.dragRaw = '\n';
        if (act === 'drag' && node.tagName === 'BR' && heard(node, holder)) result.dragHeardMarked = result.dragHeard = '\n';
        if (block) for (const key of ['shown', 'unrendered', 'raw', 'dragShown', 'dragDisplay', 'dragHeardMarked', 'dragHeard', 'dragRaw']) if (result[key]) result[key] = '\n' + result[key] + '\n';
      }
    }
    result.undetermined ||= geometry.exhausted;
    if (result.undetermined) { result.shown = ''; result.dragShown = ''; result.dragDisplay = ''; result.dragHeardMarked = ''; result.dragHeard = ''; result.dragRaw = ''; result.unrendered = ''; result.pending = false; }
    const holders = fragmentCache.get(node) ?? new Map();
    holders.set(holder, result); fragmentCache.set(node, holders);
    return result;
  };
  const paintedText = node => secret.redactLabelled(fragmentText(node).shown);
  const hiddenShape = node => {
    // A screen-reader live region has layout, but a clipped one-pixel box
    // is not visual feedback from an unrelated gesture.
    for (let current = node; current?.nodeType === 1; current = current.parentElement ?? current.getRootNode?.().host) {
      const style = styleOf(current), rect = current.getBoundingClientRect?.();
      const clip = `${style.clip ?? ''}`.replace(/\s+/gu, '');
      if (/^rect\(0(?:px)?,0(?:px)?,(?:0|1)(?:px)?,(?:0|1)(?:px)?\)$/u.test(clip)
        || /inset\(50%\)/u.test(`${style.clipPath ?? ''}`)
        || rect && rect.width <= 1 && rect.height <= 1 && ['hidden', 'clip'].includes(style.overflow)) return true;
    }
    return false;
  };
  let state;
  const noticeText = (node, value, spoken = false) => {
    if (inPlayer(node)) mediaLive.add(node);
    return __APC_NOTICE_TEXT__(act === 'drag' ? value : norm(secret.redactLabelled(value)), { requestedValue,
      controlLabel: act === 'drag' ? state?.rawLabel : state?.before?.label, visuallyHidden: !spoken && hiddenShape(node), role: node.getAttribute('role'),
      inMediaPlayer: mediaLive.has(node) });
  };
  const read = node => ({ label: text(node), role: node.getAttribute('role') || (node.type === 'checkbox' ? 'checkbox' : node.tagName.toLowerCase()),
    pressed: node.getAttribute('aria-pressed'), checked: node.hasAttribute('aria-checked') ? node.getAttribute('aria-checked')
      : node.type === 'checkbox' ? String(node.checked) : null,
    ...(() => {
      if (typeof requestedValue !== 'string' || secret.protectedField(node, text(node))) return {};
      const editable = ['INPUT', 'TEXTAREA', 'SELECT'].includes(node.tagName) || node.isContentEditable;
      if (!editable || node.tagName === 'INPUT' && ['checkbox', 'radio', 'file', 'button', 'submit', 'reset'].includes(node.type)) return {};
      const actual = node.isContentEditable ? node.innerText : node.value;
      const clean = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
      const matches = node.isContentEditable ? clean(actual) === clean(requestedValue) : actual === requestedValue;
      const selected = node.tagName === 'SELECT' && [...(node.selectedOptions ?? [])]
        .some(option => clean(option.textContent).toLowerCase() === clean(requestedValue).toLowerCase());
      const safeValue = typeof actual === 'string' ? secret.redactLabelled(actual) : undefined;
      return { value: safeValue, valueComparable: safeValue === actual, valueMatches: matches || selected };
    })() });
  const identity = node => {
    const root = node.getRootNode?.() ?? document;
    const byIds = attribute => `${node.getAttribute(attribute) ?? ''}`.split(/\s+/u).filter(Boolean)
      .map(id => root.getElementById?.(id) ?? document.getElementById?.(id)).filter(Boolean).map(text).join(' ');
    const label = byIds('aria-labelledby') || node.getAttribute('aria-label')
      || [...(node.labels ?? [])].map(text).join(' ');
    return { id: node.id, name: node.getAttribute('name'), label,
      kind: node.getAttribute('role') || `${node.tagName}:${node.type ?? ''}` };
  };
  const resolve = () => {
    const target = state.target, expected = state.targetIdentity;
    if (!target || !expected) return null;
    const candidates = __APC_NOTICE_ROOTS__(document)
      .all('input, textarea, select, [contenteditable], [role~="textbox"], [role~="combobox"], [role~="spinbutton"], [role~="slider"]', 2048)
      .filter(node => identity(node).kind === expected.kind);
    // Prefer the one current visible field with this exact label. A renderer
    // may leave the old node connected while mounting its replacement.
    const labelled = expected.label ? candidates.filter(node => identity(node).label === expected.label && visible(node)) : [];
    if (labelled.length === 1) return labelled[0];
    if (target.isConnected) return target;
    for (const key of ['id', 'label', 'name']) {
      if (!expected[key]) continue;
      const matches = candidates.filter(node => identity(node)[key] === expected[key]);
      if (matches.length === 1) return matches[0];
    }
    return null;
  };
  const baseline = new Map(), lastShown = new WeakMap(), lastPainted = new WeakMap(), connected = new WeakSet();
  const initialShown = new Set(), pending = new Set();
  const initialToasts = new Set(nextDocument ? [] : deep.all(noticeSelectors.toast).filter(visible));
  const observedRoots = new Set(), entries = new Map();
  const modalSelector = '[role~="alertdialog"], dialog[open], [aria-modal="true"]';
  const ordinarySelector = noticeSelectors.all;
  const modalPaint = new WeakMap(), openedModals = new WeakSet();
  const updateModal = (node, inserted = false) => {
    const nowPainted = node.matches(modalSelector) && painted(node);
    if (state?.gestures.length && nowPainted && (inserted || !modalPaint.get(node))) openedModals.add(node);
    modalPaint.set(node, nowPainted);
  };
  const noticeHolder = node => node.matches(ordinarySelector) || openedModals.has(node);
  const whollyUnpainted = node => {
    const parts = fragmentText(node);
    // Only an entirely unpainted holder supplies template metadata. A
    // detached partial holder cannot turn its unseen suffix into evidence.
    return !parts.shown && !parts.partial && !parts.undetermined
      && !(node.isConnected === false && lastPainted.get(node));
  };
  const modal = node => {
    for (let at = node; at?.nodeType === 1; at = up(at)) {
      if (at.getAttribute('aria-modal') === 'true' || at.getAttribute('role') === 'alertdialog'
        || at.tagName === 'DIALOG' && at.hasAttribute('open')) return true;
    }
    return false;
  };
  const announced = (parent, holder) => {
    if (!cssVisible(parent) || !hiddenShape(parent) || !connected.has(holder)) return false;
    for (let at = parent; at?.nodeType === 1; at = up(at)) if (at.getAttribute('aria-hidden') === 'true') return false;
    return true;
  };
  for (const node of deep.all(selectors, 512)) {
    if (inPlayer(node)) mediaLive.add(node);
    if (node.isConnected !== false) connected.add(node);
    if (nextDocument) {
      baseline.set(node, '');
      if (node.matches(modalSelector) && painted(node)) openedModals.add(node);
      continue;
    }
    const parts = fragmentText(node);
    updateModal(node); lastPainted.set(node, Boolean(parts.shown || parts.partial || parts.undetermined));
    baseline.set(node, norm(parts.raw));
    if (parts.pending) pending.add(node);
    const shown = noticeText(node, parts.shown);
    if (shown) { lastShown.set(node, shown); initialShown.add(shown); }
  }
  const inDialog = node => {
    for (let at = node; at; at = at.assignedSlot ?? at.parentElement ?? at.getRootNode?.()?.host)
      if (at.matches?.('dialog, [role~="dialog"], [role~="alertdialog"], [aria-modal="true"], [popover]')) return true;
    return false;
  };
  const rawDragText = node => fragmentText(node).dragShown;
  const maskedDragText = node => dragText(node, fragmentText(node).dragDisplay, false);
  let dragBaseline = [], dragDisplayBaseline = [], dragDisplayLost = false, dragSpokenBaseline = [], dragRendered = new WeakMap();
  // D17i: a holder's text as rendered — whitespace collapsed, case folded where text-transform sets it. A holder whose
  // rendered text is unchanged since the press supplies no evidence, painted or spoken, whatever its raw formatting.
  const renderedKey = node => {
    const value = `${node.textContent ?? ''}`.slice(0, 65_536).normalize('NFKC').replace(/\s+/gu, ' ').trim();
    return /^(?:uppercase|lowercase|capitalize)$/u.test(`${styleOf(node).textTransform ?? ''}`) ? value.toLowerCase() : value;
  };
  const snapshotDragNotices = () => {
    if (act !== 'drag') return;
    const regions = [...new Set([...deep.all(selectors, 512), ...deep
      .all('[role~="dialog"], [role~="alertdialog"], [aria-modal="true"], dialog, [popover]', 512)])]
      .filter(node => !dragContext?.owns(node) && (node.tagName !== 'DIALOG' || node.hasAttribute('open')));
    dragBaseline = regions.map(rawDragText);
    dragSpokenBaseline = regions.flatMap(node => [fragmentText(node).dragRaw, fragmentText(node).dragHeard]);
    dragRendered = new WeakMap(regions.map(node => [node, renderedKey(node)]));
    dragDisplayBaseline = regions.map(maskedDragText);
    dragDisplayLost = textBound.exhausted === true;
  };
  snapshotDragNotices();
  const refusal = __APC_DRAG_NOTICE_REFUSAL__;
  const holds = (node, said) => {
    const current = noticeText(node, paintedText(node));
    return Boolean(current && (current === said || current.includes(said)));
  };
  const remember = (node, value, { fresh = false, wasShown = false, source = node } = {}) => {
    if (!noticeHolder(node) || !wasShown && !whollyUnpainted(node)) return;
    const said = noticeText(node, value);
    if (!said) return;
    let sources = entries.get(said);
    if (!sources) {
      sources = new Map(); entries.set(said, sources); state.notices.push(said);
      if (state.notices.length > 8) entries.delete(state.notices.shift());
    }
    const old = sources.get(source) ?? { ever: false, fresh: false, modal: false };
    sources.set(source, { node, ever: old.ever || wasShown,
      fresh: old.fresh || fresh, modal: old.modal || modal(node) });
  };
  state = { act, noticeChanged: false, noticeRefused: false, shownNotices: [], rawLabel: null, notices: [], observers: [], events: [], target: null, targetIdentity: null, before: null, gestures: [], read, resolve,
    // HOVERREVEAL28: a hover gesture's deferred snapshot (capture), run once —
    // in the task after the dispatch, or at take when that comes first.
    pendingCapture: [],
    settleCapture() {
      if (store.get(key) !== state || !state.pendingCapture.length) return;
      const todo = state.pendingCapture.splice(0), gestures = state.gestures;
      state.gestures = [];
      // (A read that throws is lost as it was inside the listener; take still answers.)
      try { for (const fn of todo) try { fn(); } catch { /* no before-state */ } } finally { state.gestures = gestures; }
    },
    bindDragContext(context) {
      if (act !== 'drag' || state.target || dragContext) return;
      // D16b: share ownership with the owner's watcher before either gesture.
      dragContext = context;
      startGeometry(); resetTextBound(); snapshotDragNotices();
    },
    scanDrag() {
      state.noticeChanged = false; state.noticeRefused = false;
      state.notices = []; state.shownNotices = [];
      if (!state.before) return;
      dragContext?.refreshSource();
      for (const node of __APC_NOTICE_ROOTS__(document).all(selectors, 512)) {
        if (node.isConnected === false || dragContext?.scopes.has(node) || dragContext?.owns(node) || inDialog(node)) continue;
        if (dragRendered.get(node) === renderedKey(node)) continue;
        const fresh = __APC_DRAG_NOTICE_FRESH__(rawDragText(node), dragBaseline);
        let feedback = noticeText(node, fresh), spoken = '';
        // D17g/D17h: text a screen reader reads in an announced holder (live/status/alert/log), written after the press
        // and absent from every notice region's text then (hidden or heard), is evidence even when visually hidden — a
        // drop or, by D8/D15a.2, a refusal. Unhiding or re-reading old text is not new text (N1).
        if (!feedback) {
          // A heard line counts when it holds written text and the whole line is new (Sol 20: an identical inline rewrite).
          const heardFresh = __APC_DRAG_NOTICE_FRESH__(fragmentText(node).dragHeardMarked, []).split('\n')
            .filter(line => line.includes('\u0000'))
            .map(line => __APC_DRAG_NOTICE_FRESH__(line.replaceAll('\u0000', ''), dragSpokenBaseline)).filter(Boolean).join('\n');
          feedback = noticeText(node, heardFresh, true);
          if (feedback) spoken = heardFresh;
        }
        if (!feedback) continue;
        if (refusal(feedback, dragContext?.names)) state.noticeRefused = true;
        else state.noticeChanged = true;
        // Mask the intact text before splitting messages (D3/S1); an announcement goes through the same redactor.
        const display = spoken ? dragText(node, spoken, false)
          : __APC_DRAG_NOTICE_FRESH__(maskedDragText(node), dragDisplayBaseline);
        const said = noticeText(node, dragDisplayLost || textBound.exhausted ? '[masked]' : display || '[masked]', Boolean(spoken));
        if (said && !state.notices.includes(said)) {
          state.notices.push(said); state.shownNotices.push(said);
          if (state.notices.length > 8) { state.notices.shift(); state.shownNotices.shift(); }
        }
      }
    },
    targetNow() {
      // (A hover's before-state is read in the task after its gesture: none yet is no evidence of a gone target.)
      if (!state.target || state.target.isConnected !== false || !state.before) return 'kept';
      const expected = state.before;
      return deep.all('button, a, input, textarea, select, [role], [contenteditable], [tabindex], [onclick]', 2048)
        .some(node => painted(node) && read(node).role === expected.role && read(node).label === expected.label) ? 'kept' : 'gone';
    },
    facts() {
      if (act === 'drag') return state.notices.map(() => ({ seen: 'shown', fresh: true }));
      // take() already recomposed every current candidate under one budget.
      // Exhausted/undetermined sources cannot supply either words or facts.
      state.notices = state.notices.filter(said => [...entries.get(said).values()]
        .some(source => !fragmentText(source.node).undetermined
          && (source.ever || holds(source.node, said) || whollyUnpainted(source.node))));
      return state.notices.map(said => {
        let seen = 'unrendered', fresh = false, inModal = false;
        for (const source of entries.get(said).values()) {
          if (fragmentText(source.node).undetermined
            || !source.ever && !holds(source.node, said) && !whollyUnpainted(source.node)) continue;
          const shown = holds(source.node, said);
          source.ever ||= shown;
          if (shown) { seen = 'shown'; inModal ||= source.modal; }
          else if (source.ever && seen !== 'shown') seen = 'gone';
          fresh ||= source.fresh;
        }
        return { seen, fresh, ...(fresh && initialShown.has(said) ? { remounted: true } : {}), ...(inModal ? { modal: true } : {}) };
      });
    },
    take(records, missing) {
      state.settleCapture();
      taking = true; startGeometry();
      if (act === 'drag') { state.flush(records); resetTextBound(); state.scanDrag(); return; }
      state.flush(records);
      const candidates = new Set([...baseline.keys(), ...__APC_NOTICE_ROOTS__(document).all(selectors, 512)]);
      state.scan(candidates);
      if (missing) state.scanNext();
    },
    scanNext() {
      for (const node of deep.all(selectors, 512)) {
        if (!noticeHolder(node)) continue;
        const shown = paintedText(node);
        if (shown && __APC_NOTICE_RULES__.ratePatterns.some(pattern => new RegExp(pattern, 'iu').test(shown)))
          remember(node, shown, { fresh: true, wasShown: true });
      }
    },
    scan(candidates = [], changed = new Set(), inserted = new Set(), removed = new Set()) {
      for (const node of new Set(candidates)) {
        const parts = fragmentText(node), current = norm(parts.raw), old = baseline.get(node);
        const shown = noticeText(node, parts.shown), prior = lastShown.get(node);
        const written = changed.has(node) || current !== old && current !== '' || Boolean(shown && !prior);
        const isInserted = inserted.has(node);
        updateModal(node, isInserted);
        const live = node.matches('[role~="alert"], [role~="alertdialog"], dialog[open], [aria-modal="true"], [aria-live]:not([aria-live="off"]), [role~="status"]');
        if (state.gestures.length && noticeHolder(node)
          && (live || !initialToasts.has(node) || modal(node))) {
          if (written || isInserted || removed.has(node)) {
            if (shown) remember(node, shown, { fresh: written || isInserted, wasShown: true });
            if (parts.unrendered) remember(node, parts.unrendered, { fresh: written || isInserted });
          }
          if (prior && prior !== shown && (entries.has(prior) || !current || node.isConnected === false))
            remember(node, prior, { wasShown: true });
        }
        if (parts.pending && node.isConnected !== false && (pending.has(node) || state.gestures.length)) pending.add(node);
        else pending.delete(node);
        baseline.set(node, current); lastShown.set(node, shown);
        if (node.isConnected !== false) { connected.add(node); lastPainted.set(node, Boolean(parts.shown || parts.partial || parts.undetermined)); }
      }
    },
    poll() {
      if (act === 'drag') return;
      startGeometry();
      const candidates = [...pending];
      for (const node of candidates) invalidate(node, true);
      state.scan(candidates);
    },
    flush(records = []) {
      // D15: removed/reverted notices cannot vote; take reads final paint. D17h: a drag notes only which text a
      // mutation wrote after the press (changed or inserted text nodes).
      if (act === 'drag') {
        if (state.gestures.length) for (const record of records) {
          if (record.type === 'characterData') markDragWritten(record.target);
          else for (const node of record.addedNodes ?? []) markDragWritten(node);
        }
        return;
      }
      if (!taking) startGeometry();
      const candidates = new Set(), changed = new Set(), inserted = new Set(), removed = new Set();
      // Historical DOM-only ports call their observer with no records and
      // have no Range API. Preserve that seam without giving real documents
      // a full-scan timer/mutation fallback.
      if (!document.createRange && !records.length) for (const node of baseline.keys()) {
        invalidate(node, true); candidates.add(node);
      }
      const holdersOf = node => {
        const out = [];
        for (let at = node?.nodeType === 1 ? node : node?.parentElement ?? node?.parentNode; at?.nodeType === 1; at = up(at))
          if (at.matches(selectors)) out.push(at);
        return out;
      };
      const discover = (node, adding = false, removing = false) => {
        if (node.nodeType !== 1) return;
        // Discover only inside the mutated subtree. Text writes never rebuild
        // the document's shadow-root inventory or query its other regions.
        const scopes = [__APC_NOTICE_ROOTS__(node), ...(node.shadowRoot ? [__APC_NOTICE_ROOTS__(node.shadowRoot)] : [])];
        const local = { roots: [...new Set(scopes.flatMap(scope => scope.roots))],
          all: (selector, limit) => [...new Set(scopes.flatMap(scope => scope.all(selector, limit)))].slice(0, limit) };
        for (const root of local.roots) if (root.nodeType !== 1 && !deep.roots.includes(root)) deep.roots.push(root);
        if (mediaNodes) for (const media of [...(node.matches(__APC_NOTICE_RULES__.mediaElementsSelector) ? [node] : []),
          ...local.all(__APC_NOTICE_RULES__.mediaElementsSelector, 512)]) {
          if (removing) mediaNodes.delete(media); else mediaNodes.add(media);
        }
        for (const item of [...(node.matches(selectors) ? [node] : []), ...local.all(selectors, 512)]) {
          candidates.add(item); if (adding) inserted.add(item); else if (removing) removed.add(item);
          // Section 3's inserted-alert exception still applies only to its
          // written fragments; CSS/aria-hidden siblings cannot borrow it.
          if (adding && state.gestures.length && item.getAttribute('role') === 'alert') {
            connected.add(item); writeFragments(item, [item]);
          }
        }
      };
      for (const record of records) {
        const holders = holdersOf(record.target);
        for (const holder of holders) {
          candidates.add(holder);
          if (record.type === 'characterData' || record.type === 'childList' && record.addedNodes?.length) changed.add(holder);
        }
        invalidate(record.target, record.type === 'attributes');
        if (record.type === 'characterData' && state.gestures.length) writeFragments(record.target, holders.filter(holder => connected.has(holder)));
        if (record.type === 'attributes') discover(record.target);
        for (const [nodes, adding] of [[record.addedNodes ?? [], true], [record.removedNodes ?? [], false]]) for (const node of nodes) {
          if (adding && !document.createRange && node.nodeType === 3 && state.gestures.length) for (const holder of holders)
            remember(holder, privateSource(record.target) ? '[masked]' : node.textContent, { source: node, fresh: true });
          if (!adding && node.nodeType === 3 && state.gestures.length) for (const holder of holders) {
            const parent = record.target?.nodeType === 1 ? record.target : record.target?.parentElement;
            const previous = fragmentCache.get(node)?.get(holder);
            const value = norm(previous?.partial ? previous.shown
              : privateSource(parent) ? '[masked]' : secret.redactLabelled(node.textContent ?? ''));
            const prior = lastShown.get(holder);
            // Removal cannot create a fresh announcement or paint observation.
            remember(holder, value, { source: node, wasShown: Boolean(prior && prior.includes(value)) });
          }
          invalidate(node, true);
          if (adding && state.gestures.length && holders.some(holder => connected.has(holder))) writeFragments(node, holders.filter(holder => connected.has(holder)));
          discover(node, adding, !adding);
        }
      }
      if (records.some(record => record.type === 'childList'
        && [...record.addedNodes ?? [], ...record.removedNodes ?? []].some(node => node.nodeType === 1))) { players = null; observeRoots(); }
      state.scan(candidates, changed, inserted, removed);
    } };
  const publishGesture = () => {
    try { if (typeof ownerGesture === 'string' && typeof globalThis[ownerGesture] === 'function')
      globalThis[ownerGesture](JSON.stringify({ key, doc: performance.timeOrigin, frameUrl: location.href, gestures: state.gestures }));
    } catch { /* owner collection is best effort; page text never enters it */ }
  };
  const capture = event => {
    resetTextBound();
    const first = !state.gestures.length;
    // The records delivered before this gesture are taken inside it (no
    // layout read), so none of them can pass for the gesture's own.
    const records = first ? state.observers.flatMap(observer => observer.takeRecords?.() ?? []) : [];
    // Capture modal eligibility before the first gesture, even when no
    // mutation record was delivered between begin and input dispatch.
    const snapshotFirst = () => {
      state.flush(records);
      for (const node of __APC_NOTICE_ROOTS__(document).all(modalSelector, 512)) updateModal(node);
    };
    // HOVERREVEAL28 (FC-0170): a hover's gesture is one pointerover. A style
    // or layout pass forced inside that dispatch (innerText, getComputedStyle,
    // getClientRects) makes Chrome re-hit-test under the resting pointer at
    // once, so a hover whose own effect moves its target (a :hover menu
    // closing pushes the page up) loses the target it just reached, and what
    // the pointer revealed is gone before the act reads it (measured: the
    // pointerout/pointerover pair came in the same millisecond; deferred, the
    // hover rests as a person's would). The gesture mark and the target are
    // taken inside the event; the first-gesture snapshot and the target's
    // before-state run in the next task, when the dispatch has ended (or at
    // take, when that comes first), seen as before the gesture (the gesture
    // count is masked while they read). Every other act's gesture (pointerdown,
    // keys, input, drop) snapshots as before.
    const afterDispatch = act === 'hover' ? fn => { state.pendingCapture.push(fn); setTimeout(state.settleCapture, 0); } : fn => fn();
    if (first && act !== 'hover') snapshotFirst();
    const stamp = () => performance.timeOrigin + performance.now();
    const gesture = { from: stamp(), until: null };
    state.gestures.push(gesture);
    if (state.gestures.length > 64) state.gestures.shift();
    gestureEvents.set(event, gesture);
    publishGesture();
    if (state.target) { if (first && act === 'hover') afterDispatch(snapshotFirst); return; }
    // Capture the actual pressed node, including controls inside open roots.
    // beforeinput precedes a fill's mutation; a later click in the same act
    // must not replace the first pressed control's state.
    const path = event.composedPath();
    let found = path.find(node => node?.nodeType === 1 && node.matches('button, a, input, textarea, select, [role], [contenteditable], [tabindex], [onclick], [aria-pressed]')) ?? null;
    const control = found !== null;
    if (!found) found = path.find(candidate => candidate?.nodeType === 1) ?? null;
    if (found) state.target = found;
    afterDispatch(() => {
      if (first && act === 'hover') snapshotFirst();
      if (!found) return;
      state.targetIdentity = identity(found);
      state.before = control ? read(found) : { ...read(found), control: false };
    });
    if (act === 'drag' && state.target) state.rawLabel = state.target.getAttribute('aria-label')
      || `${state.target.innerText ?? state.target.textContent ?? ''}`.slice(0, 2048);
  };
  // A fill's field is known before any event (FIELDFIX21 K7): its before-state is read now, so a page that rewrites or
  // reverts it from its own input handler, and a writer that sets the value before any key event (the account lane),
  // are compared with what it held. One visible field with exactly that label, else the first gesture decides as before.
  if (act === 'fill' && typeof requestedLabel === 'string' && requestedLabel.trim()) {
    const fold = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
    const wantedLabel = fold(requestedLabel);
    const named = deep.all('input, textarea, select, [contenteditable], [role~="textbox"], [role~="combobox"], [role~="spinbutton"], [role~="slider"]', 2048)
      .filter(node => visible(node) && fold(identity(node).label) === wantedLabel);
    if (named.length === 1) { state.target = named[0]; state.targetIdentity = identity(named[0]); state.before = read(named[0]); }
  }
  const eventTypes = act === 'hover' ? ['pointerover'] : act === 'scroll' ? ['wheel']
    : ['pointerdown', 'click', 'keydown', 'beforeinput', 'input', 'change', 'dragstart', 'drop'];
  const gestureEvents = new WeakMap();
  // Registered after the application's listeners, at the end of bubbling.
  // A capture-listener microtask can run *before* the target listener. If
  // propagation is stopped, the owner retains the start and bounds the
  // request window by settle and the initiating frame/document lifetime.
  const endGesture = event => { const gesture = gestureEvents.get(event);
    if (gesture) { gesture.until = performance.timeOrigin + performance.now(); publishGesture(); } };
  for (const type of eventTypes) {
    document.addEventListener(type, capture, true); state.events.push([document, type, capture, true]);
    const window = document.defaultView ?? document;
    window.addEventListener(type, endGesture, false); state.events.push([window, type, endGesture, false]);
  }
  function observeRoots() { for (const root of deep.roots) {
    if (observedRoots.has(root)) continue;
    observedRoots.add(root);
    const observer = new MutationObserver(records => state.flush(records));
    observer.observe(root, { subtree: true, childList: true, characterData: true, attributes: true,
      attributeFilter: ['role', 'aria-live', 'class', 'style', 'hidden', 'open', 'aria-hidden', 'aria-modal', 'inert', 'popover'] });
    state.observers.push(observer);
  } }
  observeRoots();
  if (act === 'drag' && dragContext) for (const watcher of store.values()) watcher.bindDragContext?.(dragContext);
  store.set(key, state);
  const poll = () => { if (store.get(key) !== state) return; state.poll(); state.timer = setTimeout(poll, 50); state.timer?.unref?.(); };
  if (act !== 'drag') { state.timer = setTimeout(poll, 50); state.timer?.unref?.(); }
  return { doc: performance.timeOrigin, frameUrl: location.href };
}

export const actionNoticeInDocument = new Function(`return ${noticeInDocument.toString()
  .replace('__APC_NOTICE_SELECTORS__', JSON.stringify(NOTICE_CANDIDATE_SELECTORS))
  .replaceAll('__APC_NOTICE_ROOTS__', `(${openShadowQuery})`).replace('__APC_NOTICE_SECRET__', `(${secretDisplayContractSource})`)
  .replaceAll('__APC_NOTICE_MEDIA__', `(${mediaNoticeContextSource})`).replaceAll('__APC_NOTICE_PLAYERS__', `(${mediaPlayersSource})`)
  .replace('__APC_NOTICE_CLIP__', () => `(${noticeClipBox})`)
  .replaceAll('__APC_NOTICE_RULES__', JSON.stringify(ACTION_NOTICE_RULES))
  .replace('__APC_DRAG_NOTICE_REFUSAL__', `(${dragNoticeRefusal})`)
  .replaceAll('__APC_DRAG_NOTICE_FRESH__', `(${freshDragNoticeText})`)
  .replace('__APC_NOTICE_TEXT__', `((notice, context) => (${actionNoticeText})(notice, context, ${JSON.stringify(ACTION_NOTICE_RULES)}))`)};`)();

// One session owns origin cooldowns and consecutive family failures. Reads
// return before touching a clock, random source, timer, or page. A normal act
// never schedules a delay and returns the original receipt object unchanged.
export function createActionNoticeSession({ now = Date.now, random = Math.random,
  wait = (ms, signal) => new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(signal.reason ?? new Error('action ended')); return; }
    const abort = () => { clearTimeout(timer); reject(signal.reason ?? new Error('action ended')); };
    const timer = setTimeout(() => { signal?.removeEventListener('abort', abort); resolve(); }, ms);
    signal?.addEventListener('abort', abort, { once: true });
  }) } = {}) {
  const origins = new Map();
  let sequence = 0;
  async function read(scope, op, token) {
    const input = { op, key: token.key, withheld: token.withheld, requestedValue: token.command.value, act: token.command.action ?? token.command.op,
      ...(op === 'begin' && token.owners?.[token.scopes.indexOf(scope)]?.name
        ? { ownerGesture: token.owners[token.scopes.indexOf(scope)].name } : {}),
      ...(typeof token.command.label === 'string' ? { requestedLabel: token.command.label } : {}) };
    if (op === 'begin' && token.signal?.aborted) return null;
    const limit = Math.min(600, Math.max(0, token.deadlineAtMs - now()));
    if (limit <= 0 && op === 'begin') return null;
    let late = false, timer, abort;
    const pending = Promise.resolve().then(() => scope.evaluate(actionNoticeInDocument, input)).catch(() => null);
    const ended = new Promise(resolve => {
      const finish = () => { late = true; resolve(null); };
      timer = setTimeout(finish, Math.max(1, limit));
      abort = finish;
      token.signal?.addEventListener('abort', abort, { once: true });
      if (token.signal?.aborted) finish();
    });
    try { return await Promise.race([pending, ended]); }
    finally {
      clearTimeout(timer); token.signal?.removeEventListener('abort', abort);
      if (late && op === 'begin') void pending.then(() => scope.evaluate(actionNoticeInDocument,
        { op: 'cancel', key: token.key })).catch(() => null);
    }
  }
  async function begin(page, command, { deadlineAtMs = Infinity, signal = null, eventPage = page, withheld = false, captureGesture = null } = {}) {
    const op = command.action ?? command.op;
    if (!NOTICE_ACTS.has(op) || !page) return null;
    let origin;
    try { origin = new URL(page.url()).origin; } catch { return null; }
    const policy = origins.get(origin);
    let waitedMs = 0;
    if (NOTICE_WRITES.has(op) && policy?.until > now()) {
      const delay = Math.ceil(policy.until - now());
      if (now() + delay >= deadlineAtMs) return { refused: true, origin, retryAfterMs: delay };
      const started = now();
      await wait(delay, signal);
      waitedMs = Math.max(delay, now() - started);
      policy.until = 0;
    }
    const key = `notice-${++sequence}`;
    const mainFrame = page.mainFrame?.() ?? page;
    const readable = frame => { try { return /^(?:https?:|about:srcdoc)/iu.test(frame.url()) || frame.url() === ''; } catch { return false; } };
    const scopes = [page, ...(page.frames?.() ?? []).filter(frame => frame !== mainFrame && readable(frame)).slice(0, 6)];
    const frames = [eventPage.mainFrame?.() ?? eventPage, ...(eventPage.frames?.() ?? [])
      .filter(frame => frame !== eventPage.mainFrame?.() && readable(frame)).slice(0, 6)];
    const token = { key, origin, page, scopes, frames, command, waitedMs, calls: [], requests: new Map(), closed: false,
      deadlineAtMs, signal, startedAtMs: now(), withheld, marks: [], gestureReads: [], ownerMarks: [], owners: [], urls: scopes.map(scope => scope.url()) };
    if (typeof captureGesture === 'function') token.owners = await Promise.all(frames.map((frame, index) =>
      Promise.resolve().then(() => captureGesture(frame, key, mark => {
        if (!token.ownerClosed) token.ownerMarks[index] = mark;
      })).catch(() => null)));
    const request = call => {
      try {
        // Record reads and writes before take. Ownership and warning grade
        // are resolved against the gesture's frame/document/window at finish.
        const kind = call.resourceType(), index = frames.indexOf(call.frame());
        if (['fetch', 'xhr', 'document'].includes(kind)
          && /^https?:$/u.test(new URL(call.url()).protocol) && index >= 0)
          {
            token.requests.set(call, { index, kind, method: call.method(), url: call.url(), frameUrl: call.frame().url(),
              sourceDoc: token.marks[index]?.doc, frameId: token.owners[index]?.frameId,
              documentActive: token.owners[index]?.documentActive, startedAtMs: call.timing?.().startTime });
            // Read a closed gesture mark while the old document is still
            // alive. Navigation can destroy its observer before take().
            if (kind === 'document') token.gestureReads.push(read(scopes[index], 'mark', token).then(mark => ({ index,
              mark: mark && { ...mark, ...(token.owners[index]?.frameId ? { frameId: token.owners[index].frameId } : {}) } })));
          }
      } catch { /* no attributable request */ }
    };
    const response = reply => {
      try {
      const call = reply.request();
      if (!token.requests.has(call)) return;
      const status = reply.status(), headers = reply.headers();
      if (status === 429 || status === 503 || status >= 200 && status < 400
        && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(token.requests.get(call).method))
        token.calls.push({ ...token.requests.get(call), request: call, startedAtMs: call.timing?.().startTime, status, retryAfter: headers['retry-after'] });
      } catch { /* incomplete response metadata is not rate evidence */ }
    };
    token.stop = () => { eventPage.off?.('request', request); eventPage.off?.('response', response); };
    token.release = () => { token.ownerClosed = true; token.owners.forEach(owner => owner?.stop?.()); };
    eventPage.on?.('request', request); eventPage.on?.('response', response);
    // Withheld text still permits gesture/progress and HTTP facts. The reader
    // only returns closed marks at begin; take is redacted below before use.
    token.marks = await Promise.all(scopes.map(scope => read(scope, 'begin', token)));
    return token;
  }
  async function finish(token, result) {
    if (!token || token.closed || token.refused) return result;
    const settledAtMs = now();
    token.closed = true; token.stop();
    const samples = await Promise.all(token.scopes.map(scope => read(scope, 'take', token)));
    // The isolated reads flush binding events already emitted by the old
    // document. Keep their listeners through that flush, then release them.
    token.release();
    const retained = [...token.ownerMarks.map((mark, index) => ({ index, mark })), ...await Promise.all(token.gestureReads)].filter(Boolean);
    const hasGesture = value => value?.gestures?.length > 0 || value?.gesture && !Array.isArray(value.gestures);
    let gestureIndex = samples.findIndex(hasGesture);
    if (gestureIndex < 0) gestureIndex = retained.find(value => hasGesture(value.mark)
      && value.mark.doc === token.marks[value.index]?.doc)?.index ?? -1;
    // Only this scope can establish progress. An ad frame reloading cannot
    // turn a stationary submit into a successful navigation.
    const index = gestureIndex < 0 ? 0 : gestureIndex;
    const sample = samples[index] ?? null, mark = token.marks[index];
    const gestureMark = hasGesture(sample) ? sample : retained.find(value => value.index === index
      && value.mark?.doc === mark?.doc && hasGesture(value.mark))?.mark;
    const sameSite = (first, second) => {
      try {
        const a = new URL(first), b = new URL(second);
        return a.protocol === b.protocol && (a.hostname === b.hostname
          || getDomain(a.hostname, { allowPrivateDomains: true }) !== null
          && getDomain(a.hostname, { allowPrivateDomains: true }) === getDomain(b.hostname, { allowPrivateDomains: true }));
      } catch { return false; }
    };
    const own = url => sameSite(url, token.urls[index]) || sameSite(url, token.urls[0]);
    const samePath = (first, second) => {
      try { const a = new URL(first), b = new URL(second); return a.origin === b.origin && a.pathname === b.pathname; }
      catch { return false; }
    };
    const ownership = item => {
      if (item.index !== index || !(item.kind === 'document' ? own(item.url) : sameSite(item.url, token.urls[index]))
        || !Number.isFinite(item.startedAtMs)) return null;
      const source = samples[item.index], began = token.marks[item.index];
      const gestureFrameId = gestureMark === sample ? token.owners[index]?.frameId : gestureMark?.frameId;
      const sameOwner = item.frameId === undefined || item.frameId === gestureFrameId;
      const retainedOwn = sameOwner && gestureMark?.doc === began?.doc && item.sourceDoc === began?.doc;
      // Preserve the document-response branch: a navigation can destroy its
      // store before the owner receives the closing gesture mark.
      if (item.kind === 'document') {
        if (sample?.missing && mark && sameOwner && item.startedAtMs >= token.startedAtMs) return 'document';
        if (sample === null && retainedOwn && item.frameId !== undefined)
          return gestureMark.gestures?.some(gesture => item.startedAtMs >= gesture.from
            && (gesture.until === null || item.startedAtMs <= gesture.until + ACTION_NOTICE_RULES.attributionSlackMs)) ? 'document' : null;
        if (!sameOwner || !retainedOwn && (source?.missing || began && source?.doc !== began.doc)) return null;
        return gestureMark?.gestures?.some(gesture => item.startedAtMs >= gesture.from && gesture.until !== null
          && item.startedAtMs <= gesture.until + ACTION_NOTICE_RULES.attributionSlackMs) ? 'document' : null;
      }
      if (!retainedOwn || item.documentActive === false) return null;
      const gestures = gestureMark?.gestures ?? [];
      const inWindow = gestures.some(gesture => item.startedAtMs >= gesture.from
        && item.startedAtMs <= (gesture.until ?? gesture.from) + ACTION_NOTICE_RULES.attributionSlackMs
        && (gesture.until !== null || item.startedAtMs <= settledAtMs
          && (item.documentActive === true || item.frameId === undefined && source?.doc === began?.doc)));
      if (inWindow) return 'own';
      // Later reads are outside N8c. A later write still speaks, but cannot
      // claim to be the act's request or start/extend the origin cooldown.
      return !['GET', 'HEAD'].includes(item.method) && item.startedAtMs <= settledAtMs
        && gestures.some(gesture => item.startedAtMs > (gesture.until ?? gesture.from) + ACTION_NOTICE_RULES.attributionSlackMs)
        && (item.documentActive === true || item.frameId === undefined && source?.doc === began?.doc) ? 'later' : null;
    };
    const calls = token.calls.map(item => ({ ...item, ownership: ownership(item) })).filter(item => item.ownership);
    const rateCalls = calls.filter(item => item.status === 429 || item.status === 503);
    const documentHttp = rateCalls.find(item => item.ownership === 'document');
    const executed = actionExecuted(result);
    const progress = mark ? actionProgress({ result, executed, before: sample?.before, after: sample?.after, target: sample?.target,
      begin: mark, take: sample, requestedValue: token.command.value, documentRefused: Boolean(documentHttp) }) : null;
    const succeeded = item => progress && calls.some(other => other.request !== item.request && other.ownership === 'own'
      && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(other.method) && other.status >= 200 && other.status < 400);
    const call = documentHttp ?? rateCalls.find(item => item.ownership === 'own'
      && !['GET', 'HEAD'].includes(item.method) && !succeeded(item));
    const http = call ? { ...call, missing: sample?.missing === true || sample === null && call.kind === 'document' } : null;
    const warningHttp = !http ? rateCalls[0] : null;
    const observations = [];
    if (!token.withheld) samples.forEach((value, at) => (value?.notices ?? []).forEach((notice, number) => {
      const said = actionNoticeText(notice, { requestedValue: token.command.value,
        controlLabel: sample?.before?.label ?? token.command.phrase });
      if (!said) return;
      const fact = value.facts?.[number] ?? { seen: 'shown', fresh: true };
      const doc = value.missing ? 'next' : at === 0 || at === index || own(value.frameUrl ?? token.urls[at]) ? 'own' : 'frame';
      observations.push({ said, seen: fact.seen, fresh: fact.fresh && !(progress && fact.remounted && !value.missing), doc, ...(doc === 'next' && at === index && hasGesture(gestureMark) && gestureMark.doc === mark?.doc && mark?.doc !== value.doc
        && samePath(mark?.frameUrl, value.frameUrl) ? { ownNext: true } : {}), modal: fact.modal === true });
    }));
    // A next-document duplicate outside the gesture scope cannot erase its
    // ownership or lend it freshness. Merge only equivalent provenance.
    const noticeKey = item => `${item.doc}:${Boolean(item.ownNext)}:${item.said}`;
    const notices = [...new Map(observations.map(item => [noticeKey(item), observations.filter(other => noticeKey(other) === noticeKey(item))
      .reduce((best, next) => {
        const rank = value => (value.doc === 'own' ? 8 : 0) + ({ shown: 3, gone: 2, unrendered: 1 }[value.seen] ?? 0);
        const strong = rank(next) > rank(best) ? next : best;
        return { ...strong, fresh: best.fresh || next.fresh, modal: best.modal || next.modal };
      }, item)] )).values()];
    const family = toggleFamily(sample?.before) ?? (result?.filled === true ? `fill:${result.label ?? token.command.label ?? ''}` : null);
    const effect = actionEffect({ before: sample?.before, after: sample?.after, result, requestedValue: token.command.value });
    const previous = origins.get(token.origin) ?? { signals: 0, until: 0, family: null, occurrences: 0 };
    const occurrences = executed && effect === 'unchanged' && family ? previous.family === family ? previous.occurrences + 1 : 1 : 0;
    const rate = notices.filter(item => classifyActionNotice({ notice: item.said }).refused);
    const verdict = actionRateVerdict({ executed, progress, notices: rate, http,
      repeat: effect === 'unchanged' && occurrences >= ACTION_NOTICE_RULES.unchangedThreshold });
    const grade = item => (item.doc === 'own' || item.doc === 'next' && item.ownNext) && item.fresh && ['shown', 'gone'].includes(item.seen);
    const ordinary = notices.filter(item => !rate.includes(item) && item.seen !== 'unrendered');
    const refusalNotices = verdict.refused ? rate.filter(grade) : [];
    const notice = boundedNotice([...ordinary, ...refusalNotices].map(item => item.said).join(' · '));
    // An act that never ran has no notice to read; only an act that ran or was refused reports an unread scan.
    const noticeUnread = sample === null && (executed || Boolean(verdict.refused));
    const warning = !noticeUnread && rate.filter(item => !refusalNotices.includes(item)).sort((a, b) =>
      ({ shown: 3, gone: 2, unrendered: 1 }[b.seen] - { shown: 3, gone: 2, unrendered: 1 }[a.seen]))[0];
    const rateResponse = http ?? warningHttp;
    const retry = rateResponse ? classifyActionNotice({ ...rateResponse, now: now() }).retryAfterMs : undefined;
    // An unchanged toggle describes its control, not the whole page. Keep an
    // already observed address change in the receipt (including an unconfirmed
    // press); the control-state signal still participates in J's repeat policy.
    const receiptEffect = effect === 'unchanged' && result?.effect?.elsewhere?.address ? null : effect;
    const evidence = { ...(notice ? { notice } : {}), ...(receiptEffect ? { effect: receiptEffect } : {}), ...verdict,
      ...(noticeUnread ? { noticeUnread: true } : {}),
      ...(refusalNotices.some(item => item.ownNext) ? { doc: 'next' } : {}),
      ...(http ? { status: http.status, ...(retry !== undefined ? { retryAfterMs: retry } : {}) } : {}),
      ...(verdict.refused && occurrences > 0 ? { occurrences } : {}),
      ...(warningHttp && retry !== undefined ? { retryAfterMs: retry } : {}),
      ...(warning || warningHttp ? { rateWarning: { ...(warning ? { ...(warning.seen !== 'unrendered' ? { said: boundedNotice(warning.said) } : {}),
        seen: warning.seen, fresh: warning.fresh, doc: warning.doc } : {}),
        ...(warningHttp ? { basis: 'http', status: warningHttp.status, doc: 'own',
          ...(retry !== undefined ? { retryAfterMs: retry } : {}) } : {}) }, ...(progress ? { progress } : {}) } : {}) };
    if (executed) { previous.family = family; previous.occurrences = occurrences; }
    if (verdict.refused) {
      previous.signals += 1;
      // Warning Retry-After is reported, but cannot enlarge a separate
      // notice/repeat refusal's cooldown. Only refusal-grade HTTP sets it.
      previous.until = now() + actionBackoff({ signals: previous.signals, random: random(), retryAfterMs: http ? retry : undefined });
    } else if (executed && progress && progress !== 'document' && !sample?.missing && !rate.length && !rateResponse) {
      previous.signals = Math.floor(previous.signals / 2);
    }
    if (executed || verdict.refused) origins.set(token.origin, previous);
    if (!Object.keys(evidence).length && !token.waitedMs) return result;
    return { ...result, ...(evidence.effect && result?.effect && typeof result.effect === 'object' ? { effectDetails: result.effect } : {}),
      ...evidence, ...(effect === 'differs' && !result?.sensitiveKind && typeof sample?.after?.value === 'string'
        ? { pageValue: sample.after.value.slice(0, ACTION_NOTICE_RULES.noticeChars) } : {}), ...(verdict.refused ? { ok: false } : {}),
      ...(token.waitedMs ? { backoff: { waitedMs: token.waitedMs } } : {}) };
  }

  async function cancel(token) {
    if (!token || token.closed || token.refused) return;
    token.closed = true; token.stop();
    await Promise.all(token.scopes.map(scope => read(scope, 'cancel', token)));
    token.release();
  }
  return { begin, finish, cancel };
}

// The channel is bound to one isolated execution context, never the page's
// main world. Its frame identity lives at the owner; only gesture times and
// the document stamp cross the binding, never page notice text.
export async function captureActionNoticeGestures({ session, contextId, frameId, key, receive,
  name = `apc_notice_${key.replace(/[^a-z0-9_]/giu, '_')}_${contextId}`, send = (method, params) => session.send(method, params) }) {
  if (!session?.on || !Number.isSafeInteger(contextId) || typeof frameId !== 'string') return null;
  let stopped = false, documentActive = true;
  const navigated = event => { if (event?.frame?.id === frameId) documentActive = false; };
  const called = event => {
    if (stopped || event?.name !== name || event.executionContextId !== contextId) return;
    try {
      const mark = JSON.parse(event.payload);
      if (mark.key !== key || !Number.isFinite(mark.doc) || !Array.isArray(mark.gestures)) return;
      const gestures = mark.gestures.slice(-64).filter(gesture => Number.isFinite(gesture.from)
        && (gesture.until === null || Number.isFinite(gesture.until) && gesture.until >= gesture.from))
        .map(({ from, until }) => ({ from, until }));
      if (gestures.length) receive({ doc: mark.doc, gestures, frameId, contextId });
    } catch { /* malformed binding input is not an owner mark */ }
  };
  session.on('Runtime.bindingCalled', called);
  session.on('Page.frameNavigated', navigated);
  try {
    await send('Runtime.addBinding', { name, executionContextId: contextId });
    // A child/OOPIF reader may own a fresh CDP session. Only the Page domain
    // is needed to distinguish replacement documents from history changes.
    await send('Page.enable', {});
  }
  catch (error) {
    stopped = true; session.off?.('Runtime.bindingCalled', called); session.off?.('Page.frameNavigated', navigated);
    // A timed-out command may still install its binding. Queue removal on
    // the same protocol channel, with the caller's cleanup allowance.
    Promise.resolve().then(() => send('Runtime.removeBinding', { name })).catch(() => {});
    throw error;
  }
  return { name, frameId, contextId, get documentActive() { return documentActive; }, stop() {
    if (stopped) return;
    stopped = true; session.off?.('Runtime.bindingCalled', called); session.off?.('Page.frameNavigated', navigated);
    Promise.resolve().then(() => send('Runtime.removeBinding', { name })).catch(() => {});
  } };
}
