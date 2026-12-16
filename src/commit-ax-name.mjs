// COMMITNEAR34 (FC-0303): a control's accessible name as the BROWSER computes it — CDP DOM.describeNode and
// Accessibility.getPartialAXTree on the node's own isolated-world session — for the commit-phrase rule
// (src/pure/commit-phrase.mjs). Never a name put together from the page's attributes: without a protocol session,
// an accessibility-tree answer, or a name or own visible words in time, the answer is null and a commit phrase is refused.
// When the browser gives the element no name because its role does not name from its content (a generic span or
// div holding words), its OWN visible words stand as its name (ruling, 3 Nov): what the phrase was matched against —
// never words of a separate control inside it, nor of parts hidden from the accessibility tree. An element with
// neither (a wordless icon, a name only inferred) has no name: null.
// Read through a global (Symbol.for('apc.commitnear34.axName')) by the activation paths, so methods that landed tests
// compile on their own stay self-contained.
import { ARIA_ENGINE_VERSION } from './vendor/playwright-aria/aria-engine.generated.mjs';
import { firefoxCommitElement, firefoxCommitName } from './commit-ax-name-firefox.mjs'; // OFFFILL1112

// The isolated world's own registry of handles (browser-kernel-isolated-dom: OBJECT_OF), read the same way.
const OBJECT_OF = `function (call) {
  const engine = globalThis.__apcAriaEngine;
  return engine && engine.version === ${JSON.stringify(ARIA_ENGINE_VERSION)} ? engine.kit.get(call.h) : undefined;
}`;

// The element's own visible words: its rendered text, less any descendant that is a control of its own or is hidden
// from the accessibility tree. Runs in the page's isolated world on the element itself.
// HIDDENABOVE (16 Nov 2026; the owner's "Pay" on a billing page was refused): `hiddenAbove` — the browser left the element
// out of its accessibility tree only because an ANCESTOR is marked aria-hidden (an overlay library hides the page behind
// its dialog that way, while a person still sees and presses every control there): its own visible words then stand as
// its name, exactly as for nameless text. The exact-name rule is unchanged; only this read is. Never read: an element
// itself marked aria-hidden, one inside an inert subtree, one not rendered visible, or a part hidden inside it.
function ownVisibleWords(element, hiddenAbove = false) {
  const CONTROL = 'a[href], button, input, select, textarea, summary, progress, meter, [contenteditable=""], [contenteditable="true"], [contenteditable="plaintext-only"], '
    + '[role~="button"], [role~="link"], [role~="checkbox"], [role~="radio"], [role~="switch"], [role~="tab"], [role~="menuitem"], '
    + '[role~="menuitemcheckbox"], [role~="menuitemradio"], [role~="option"], [role~="textbox"], [role~="combobox"], [role~="slider"], '
    + '[role~="spinbutton"], [role~="searchbox"], [role~="scrollbar"], [role~="treeitem"], [role~="separator"][tabindex], '
    + '[role~="gridcell"], [role~="progressbar"], [role~="meter"], [role~="grid"], [role~="listbox"], [role~="menu"], [role~="menubar"], '
    + '[role~="radiogroup"], [role~="tablist"], [role~="tree"], [role~="treegrid"]';
  if (!element || element.nodeType !== 1 || !element.isConnected) return null;
  if (hiddenAbove ? element.getAttribute('aria-hidden') === 'true' : element.closest('[aria-hidden="true"]')) return null;
  if (hiddenAbove && (element.closest('[inert]') || typeof element.checkVisibility !== 'function'
    || !element.checkVisibility({ visibilityProperty: true, opacityProperty: true }))) return null;
  // Hidden above, the browser's tree drops the author's own name with the element: that name comes first, as the browser
  // would have given it (aria-labelledby, then aria-label), and only without one do the visible words stand for it.
  if (hiddenAbove) {
    const squash = text => `${text ?? ''}`.replace(/\s+/gu, ' ').trim();
    const ids = squash(element.getAttribute('aria-labelledby'));
    if (ids) {
      const root = element.getRootNode();
      const labelled = squash(ids.split(' ').map(id => (root.getElementById?.(id) ?? element.ownerDocument.getElementById(id))?.textContent ?? '').join(' '));
      if (labelled) return labelled;
    }
    const label = squash(element.getAttribute('aria-label'));
    if (label) return label;
  }
  const parts = [];
  const visit = node => {
    if (node.nodeType === 3) {
      const holder = node.parentElement;
      if (holder && typeof holder.checkVisibility === 'function' && !holder.checkVisibility({ visibilityProperty: true, opacityProperty: true })) return;
      // A rendered parent box does not make fallback content (canvas/media) visible text.
      const range = node.ownerDocument.createRange();
      range.selectNodeContents(node);
      if (![...range.getClientRects()].some(rect => rect.width > 0 && rect.height > 0)) return;
      parts.push(node.data);
      return;
    }
    if (node.nodeType !== 1 || node.getAttribute('aria-hidden') === 'true' || (node !== element && node.matches(CONTROL))
      || /^(?:SCRIPT|STYLE|TEMPLATE|NOSCRIPT)$/u.test(node.tagName)) return;
    if (node.tagName === 'BR') { parts.push('\n'); return; }
    const display = node.ownerDocument.defaultView.getComputedStyle(node).display;
    const block = /^(?:block|flow-root|flex|grid|list-item|table)/u.test(display);
    if (block) parts.push('\n');
    for (const child of node.childNodes) visit(child);
    if (block) parts.push('\n');
  };
  visit(element);
  return parts.join('');
}

async function nameOfHandle(handle, withRole = false) {
  const world = handle?.world;
  const session = world?.session;
  if (typeof session?.send !== 'function' || typeof world.globalId !== 'string' || handle.id === undefined) return null;
  const made = await session.send('Runtime.callFunctionOn', { functionDeclaration: OBJECT_OF, objectId: world.globalId,
    arguments: [{ value: { h: handle.id } }], returnByValue: false, awaitPromise: false, silent: true }).catch(() => null);
  const objectId = made?.result?.objectId;
  if (typeof objectId !== 'string') return null;
  try {
    const [described, partial] = await Promise.all([
      session.send('DOM.describeNode', { objectId, depth: 0 }).catch(() => null),
      session.send('Accessibility.getPartialAXTree', { objectId, fetchRelatives: false }).catch(() => null)]);
    const backend = described?.node?.backendNodeId;
    const own = Number.isSafeInteger(backend) && Array.isArray(partial?.nodes)
      ? partial.nodes.filter(node => node?.backendDOMNodeId === backend) : [];
    // The browser's own name, when it gives one.
    if (!(Number.isSafeInteger(backend) && Array.isArray(partial?.nodes))) return null;
    const named = own.length === 1 && own[0].ignored !== true && typeof own[0].name?.value === 'string' ? own[0].name.value : '';
    // Left out of the tree because an ancestor is aria-hidden (the browser says why: ariaHiddenSubtree).
    const hiddenAbove = own.length === 1 && own[0].ignored === true
      && (own[0].ignoredReasons ?? []).some(reason => reason?.name === 'ariaHiddenSubtree');
    if (!withRole && named.trim()) return named;
    const role = withRole && own.length === 1 && own[0].ignored !== true && typeof own[0].role?.value === 'string' ? own[0].role.value : null;
    if (named.trim()) return { name: named, role };
    // None: the element's own visible words, else no name.
    const words = await handle.evaluate(ownVisibleWords, hiddenAbove).catch(() => null);
    const name = typeof words === 'string' && words.trim() ? words : null;
    return withRole ? { name, role } : name;
  } finally {
    session.send('Runtime.releaseObject', { objectId }).catch(() => {});
  }
}

const firefoxFrameWords = new Function('[, element]', `return (${ownVisibleWords})(element, false)`);

// OFFFILL1112 (rulings 119-122): a driver element of a Firefox page (the account lane's: no isolated world, no CDP
// session). The browser's own name and role for that same element (src/commit-ax-name-firefox.mjs); when the browser
// gives it none, or leaves it out of its tree, its own visible words under the same rule as above — never under an
// aria-hidden ancestor (Firefox says no reason for leaving an element out, so the HIDDENABOVE reading is not made:
// ruling 121).
async function nameOfFirefoxElement(handle, at, withRole) {
  const ax = await firefoxCommitName(at);
  if (ax === null) return null;
  if (!withRole && ax.name.trim()) return ax.name;
  if (ax.name.trim()) return { name: ax.name, role: ax.role };
  const words = await (at.top
    ? handle.evaluate(ownVisibleWords, false)
    : at.element.evaluateInUtility(firefoxFrameWords, null)).catch(() => null);
  const name = typeof words === 'string' && words.trim() ? words : null;
  return withRole ? { name, role: ax.role } : name;
}
// Only inside a commit-phrase press (the guard's phrase context): Firefox's accessibility service is started by
// nothing else — not a page load, a look, a fill, a submit or any other press (ruling 119).
const firefoxPhrasePress = () => globalThis[Symbol.for('apc.commitnear34.guard')]?.commitPhraseActive?.() === true;

// `target`: an isolated element handle, or an isolated locator (its one element is read). Null when no name is had
// within `timeoutMs`.
// (OFFFILL1112: or, in a commit-phrase press, a driver element of a Firefox page. `detail`, when given, is told
// `timedOut` when that read did not answer within `timeoutMs`, so the refusal can say so.)
export async function commitAXName(target, { timeoutMs = 2_000, withRole = false, detail = null } = {}) {
  let timer = null;
  const firefox = !target?.world && firefoxPhrasePress() ? firefoxCommitElement(target) : null;
  const read = (async () => {
    if (target?.world) return nameOfHandle(target, withRole);
    if (firefox !== null) return nameOfFirefoxElement(target, firefox, withRole);
    if (typeof target?.elementHandle !== 'function') return null;
    const handle = await target.elementHandle({ timeout: timeoutMs }).catch(() => null);
    if (!handle?.world) { await handle?.dispose?.().catch(() => {}); return null; }
    try { return await nameOfHandle(handle, withRole); } finally { await handle.dispose?.().catch(() => {}); }
  })().catch(() => null);
  return Promise.race([read, new Promise(resolve => { timer = setTimeout(() => {
    if (firefox !== null && detail !== null && typeof detail === 'object') detail.timedOut = true;
    resolve(null);
  }, timeoutMs); })])
    .finally(() => clearTimeout(timer));
}

globalThis[Symbol.for('apc.commitnear34.axName')] ??= commitAXName;

/** Reads the browser name and role from the same accessibility-tree response. */
export function commitAXNameAndRole(target, options = {}) {
  return commitAXName(target, { ...options, withRole: true });
}
