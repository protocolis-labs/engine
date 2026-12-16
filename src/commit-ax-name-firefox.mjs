// OFFFILL1112 (rulings 119-122, 11 Dec 2026): a control's accessible name and role as FIREFOX computes them, for the
// commit-phrase rule (src/commit-ax-name.mjs chooses this reader for a driver element of a Firefox page; the Chrome
// reader there is unchanged). The account lane's elements carry no CDP session, so their name was never read and every
// commit phrase was refused (`commit_name_unread`).
// The browser's own answer, for the SAME element: the lane's protocol command Accessibility.getFullAXTree { objectId }
// builds the tree from Firefox's accessibility service and marks the one node whose DOM node IS that element
// (`foundObject`). Name and role are that node's. Never a name put together from the page's attributes.
// Answers { found, name, role }: found 1 with the browser's name ('' when it gives none) and role; found 0 when the
// browser's tree leaves the element out (a plain span, a replaced or hidden element). A frame can be read only within
// the top document's site. The protocol resolves object IDs in the top document, so it needs a same-origin
// handle adopted into that document's utility context. When adoption cannot give a native name, use the vendored
// accessible-name algorithm for the selected control in its frame's own utility context.
// Calling this starts Firefox's accessibility service when it is not running: the caller (commit-ax-name.mjs) reaches
// it only for a commit-phrase press, never on a page load or any other operation (ruling 119).

import { siteOfAddress } from './pure/task-scope.mjs';
import { ARIA_ENGINE_INSTALL } from './vendor/playwright-aria/aria-engine.generated.mjs';

// Firefox's role words, as the guard's role set names them (src/commit-press-guard.mjs: `known`); any other role is
// 'other', as a role outside that set is on Chrome.
export const FIREFOX_COMMIT_ROLES = Object.freeze({ pushbutton: 'button', 'toggle button': 'button', link: 'link', pagetab: 'tab',
  menuitem: 'menuitem', checkbutton: 'checkbox', radiobutton: 'radio', switch: 'switch', 'combobox option': 'option',
  'listbox option': 'option', entry: 'textbox', section: 'generic', text: 'generic', 'text container': 'generic' });

/**
 * The driver's own element behind `handle`, when it is an element of a Firefox page reached in-process: its protocol
 * session, its object id there, and whether it is in the top document. Null for anything else. Local driver objects
 * only: no page evaluation and no protocol call.
 */
export function firefoxCommitElement(handle) {
  try {
    const connection = handle?._connection;
    if (typeof connection?.toImpl !== 'function') return null;
    const element = connection.toImpl(handle);
    if (element?.__elementhandle !== true || typeof element._objectId !== 'string' || element._objectId === '') return null;
    const page = element._page;
    if (page?.browserContext?._browser?.options?.name !== 'firefox' || typeof page.mainFrame !== 'function') return null;
    const session = element._context?.delegate?._session;
    if (typeof session?.send !== 'function') return null;
    return Object.freeze({ element, session, objectId: element._objectId, top: element._frame === page.mainFrame() });
  } catch { return null; }
}

async function nativeName({ session, objectId }) {
  let answer;
  try { answer = await session.send('Accessibility.getFullAXTree', { objectId }); } catch { return null; }
  const root = answer?.tree;
  if (root === null || typeof root !== 'object') return null;
  const marked = [];
  const pending = [root];
  while (pending.length > 0) {
    const node = pending.pop();
    if (node === null || typeof node !== 'object') return null;
    if (node.foundObject === true) { marked.push(node); if (marked.length > 1) return null; }
    if (node.children !== undefined) {
      if (!Array.isArray(node.children)) return null;
      for (const child of node.children) pending.push(child);
    }
  }
  if (marked.length === 0) return Object.freeze({ found: 0, name: '', role: null });
  const [node] = marked;
  if (typeof node.name !== 'string' || typeof node.role !== 'string') return null;
  return Object.freeze({ found: 1, name: node.name, role: FIREFOX_COMMIT_ROLES[node.role] ?? 'other' });
}

// The frame and each ancestor must still be on the top document's schemeful site. Inherited URLs use their
// parent URL here and must also pass the effective-origin check in the selected exact element's own world.
function frameScope(element) {
  const main = element._page.mainFrame();
  const chain = [];
  for (let frame = element._frame; frame; frame = frame.parentFrame()) {
    if (frame._isDetached()) return null;
    chain.unshift({ frame, url: frame.url() });
    if (frame === main) break;
  }
  if (chain.length < 2 || chain[0].frame !== main) return null;
  const first = new URL(chain[0].url);
  const site = siteOfAddress(first.href);
  if (site === null) return null;
  let address = first;
  for (const { url } of chain.slice(1)) {
    if (url === 'about:srcdoc' || url === 'about:blank') continue;
    address = new URL(url);
    if (address.protocol !== first.protocol || siteOfAddress(address.href) !== site) return null;
  }
  return { main, chain, origin: address.origin, sameOrigin: address.origin === first.origin };
}

const frameOrigin = ([, node]) => node?.isConnected && node.ownerDocument === document ? globalThis.origin : null;

// Only the actionable roles covered by native/vendored parity. A blank answer or a shape for which the utility
// reader cannot stand in for Firefox's accessibility service stays unread.
const utilityName = new Function('[, node, expectedOrigin]', `
  if (!node?.isConnected || node.ownerDocument !== document || globalThis.origin !== expectedOrigin) return null;
  (${ARIA_ENGINE_INSTALL})();
  const { roleUtils, domUtils } = globalThis.__apcAriaEngine;
  for (let ancestor = node; ancestor; ancestor = ancestor.assignedSlot ?? domUtils.parentElementOrShadowHost(ancestor)) {
    if (ancestor.hasAttribute('inert')) return null;
  }
  if (roleUtils.isElementHiddenForAria(node)) return null;
  // Firefox may supply a different, localized label for an implicit form button (for example, Submit Query).
  if (node.localName === 'input' && (
    (['submit', 'reset'].includes(node.type) && !node.getAttribute('value')?.trim())
    || (node.type === 'image' && !node.getAttribute('alt')?.trim())
  )) return null;
  const role = roleUtils.getAriaRole(node);
  if (!['button', 'link', 'tab', 'menuitem', 'checkbox', 'radio', 'switch', 'option', 'textbox'].includes(role)) return null;
  const name = roleUtils.getElementAccessibleNameText(node, false);
  return name.trim() ? { found: 1, name, role } : null;
`);

/** Read the selected element in Playwright's utility world, with its effective origin pinned by the driver. */
export async function firefoxUtilityCommitName(element, origin) {
  const result = await element.evaluateInUtility(utilityName, origin);
  return result?.found === 1 ? result : null;
}

async function adoptedNativeName(element, main) {
  let adopted;
  try {
    adopted = await element._page.delegate.adoptElementHandle(element, await main.utilityContext());
    return await nativeName({ session: adopted._context.delegate._session, objectId: adopted._objectId });
  } catch { return null; }
  finally { try { await adopted?.dispose(); } catch { /* closed with its context */ } }
}

/** The name and role for that exact element: { found, name, role }, or null. */
export async function firefoxCommitName(at) {
  if (typeof at?.session?.send !== 'function' || typeof at.objectId !== 'string') return null;
  if (at.top === true) return nativeName(at);
  try {
    const { element } = at;
    const scope = frameScope(element);
    if (scope === null || await element.evaluateInUtility(frameOrigin, null) !== scope.origin) return null;
    const native = scope.sameOrigin ? await adoptedNativeName(element, scope.main) : null;
    const name = native ?? await firefoxUtilityCommitName(element, scope.origin);
    if (scope.chain.some(({ frame, url }) => frame._isDetached() || frame.url() !== url)) return null;
    return name;
  } catch { return null; }
}
