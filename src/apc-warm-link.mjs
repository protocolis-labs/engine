// One retained anchor, one click. The isolated pointer performer rechecks its
// hit target and invokes this same admission again before down and release.
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';
import { matchesRecipePin } from './apc-recipe-runtime.mjs';

const linkIdentity = composeSecretPageFunction((node, { origin, name, href, point, until }) => {
  if (!node?.isConnected || node.ownerDocument !== document || window !== window.top || location.origin !== origin
    || node.localName !== 'a' || node.namespaceURI !== 'http://www.w3.org/1999/xhtml' || !node.hasAttribute('href')
    || node.matches('[download], [ping], [attributionsrc], [inert], [aria-disabled="true"]')) return { refused: 'anchor' };
  const engine = globalThis.__apcAriaEngine, aria = engine?.roleUtils;
  if (!engine?.kit || !aria || aria.getAriaRole(node) !== 'link' || aria.isElementHiddenForAria(node)) return { refused: 'hidden' };
  const nameOf = element => {
    const value = aria.getElementAccessibleName(element, false);
    return typeof value === 'string' ? value : value?.text;
  };
  const full = nameOf(node);
  if (full !== name || node.href !== href) return { refused: full !== name ? 'name_differs' : 'address_differs' };
  const url = new URL(node.href);
  if (url.origin !== origin || !['http:', 'https:'].includes(url.protocol) || url.username || url.password) return { refused: 'address_kind' };
  const windowTarget = node.getAttribute('target') ?? document.querySelector('base[target]')?.target ?? '';
  if (!['', '_self'].includes(windowTarget)) return { refused: 'window_target' };
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  if (secret.protectedField(node, full) !== null || secret.explicit(node)) return { refused: 'protected' };
  const fold = value => String(value ?? '').normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
  for (const other of engine.kit.resolve('a[href], [role~="link"]')) {
    if (Date.now() >= until) return { refused: 'slow_page' };
    // B3 (prototype): another link with this name is accepted only when it leads to the very same address.
    if (other !== node && aria.getAriaRole(other) === 'link' && !aria.isElementHiddenForAria(other)
      && fold(nameOf(other)) === fold(full) && other.href !== node.href) return { refused: 'name_other_address' };
  }
  // An anchor may contain another control. Require the actual hit to reach
  // this anchor without crossing a separately actionable descendant.
  if (point) {
    const root = node.getRootNode();
    let hit = root.elementFromPoint(point.x, point.y);
    while (hit && hit !== node) {
      if (hit.matches('a[href],button,input,select,textarea,iframe,summary,[onclick],[tabindex],[contenteditable=true]')
        || ['button', 'link', 'checkbox', 'radio', 'menuitem', 'option', 'switch', 'tab', 'textbox', 'combobox'].includes(aria.getAriaRole(hit))) return { refused: 'covered_control' };
      hit = hit.assignedSlot ?? hit.parentElement ?? hit.getRootNode()?.host;
    }
    if (hit !== node) return { refused: 'covered' };
  }
  const region = node.closest('nav, header, footer, aside, [role~="navigation"], [role~="banner"], [role~="contentinfo"]') ? 'nav'
    : node.closest('[role~="dialog"], dialog[open]') ? 'dialog' : node.closest('main, article, [role~="main"]') ? 'main' : 'page';
  return { attached: true, role: 'link', region, name: full, address: url.href, windowTarget };
});

// B3 (prototype): the anchor holds no control of its own, so a hit anywhere inside it reaches the anchor (the point-free
// form of linkIdentity's covered_control check, for the click that has no admission between its phases).
const plainAnchor = node => !node.querySelector('a[href],button,input,select,textarea,iframe,summary,[onclick],[tabindex],[contenteditable=true],[role]');

async function readUntil(read, until) {
  const remaining = until - Date.now();
  if (remaining <= 0) return null;
  let timer;
  try { return await Promise.race([read(), new Promise(resolve => { timer = setTimeout(() => resolve(null), remaining); })]); }
  finally { clearTimeout(timer); }
}

// B3 search (prototype): the route opens the recorded landing address of a site search itself. One navigation, by
// address, to the exact address the pin holds; nothing is typed and no page element is touched.
export async function sendWarmAddress(runtime, command, pin, { until, check, acted, settle, mark }, navigate) {
  const stopped = () => ({ ok: false, code: 'warm_link_changed' });
  if (!Number.isSafeInteger(until) || Date.now() >= until || !pin?.isCurrent?.() || pin.warmAddress !== true
    || command.op !== 'navigate' || typeof command.url !== 'string' || command.url !== pin.warmHref || typeof navigate !== 'function') return stopped();
  check();
  if (!pin.isCurrent()) return stopped();
  mark?.();
  acted();
  await navigate(command.url, until);
  await settle();
  return { ok: true, page: { url: runtime.currentAddress() } };
}

export async function sendWarmLink(runtime, command, pin, { until, check, acted, settle, mark }) {
  // B3 (prototype): every refusal names its check (a closed word, for the journal).
  const stopped = (why = 'pin') => ({ ok: false, code: 'warm_link_changed', why });
  const name = pin?.warmName ?? command.phrase, href = pin?.warmHref;
  if (!Number.isSafeInteger(until) || Date.now() >= until) return stopped('late');
  if (!pin?.isCurrent?.()) return stopped('pin_stale');
  if (!name || !href || pin.nameRel !== 'equal' || pin.role !== 'link'
    || !(command.op === 'clickPhrase' && command.phrase === name || command.op === 'navigate' && command.url === href)) return stopped('pin');
  const view = await readUntil(() => runtime.structuralView({ query: name, interactive: true, retain: true, deadlineAtMs: until }), until);
  if (!Array.isArray(view?.refs)) return stopped('view');
  if (view.framesUnread) return stopped('frames_unread');
  if (view.truncated) return stopped('view_truncated');
  const fold = value => String(value ?? '').normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
  // B3 (prototype): the structural view names a link with markup inside it (`<code>json</code> — JSON encoder`) with an
  // empty name (real run WRF4, family 09). A row is a candidate by its exact name, or by being a link to the pinned
  // address; the name is then checked on the element itself (linkIdentity: its accessible name must equal the pin's).
  const leadsThere = row => { try { return typeof row.href === 'string' && new URL(row.href, runtime.currentAddress()).href === href; } catch { return false; } };
  const matches = view.refs.filter(row => !row.frame && row.role === 'link' && (row.name === name || !row.name && leadsThere(row)));
  if (!matches.length) return stopped(view.refs.some(row => fold(row.name) === fold(name)) ? 'name_spacing' : 'name_absent');
  // B3 (prototype): several links with this exact name are tried in page order; each is accepted only if it, and every
  // other link of that name, leads to the pinned address (linkIdentity). One click at most.
  if (matches.length > 4) return stopped('name_many');
  if (matches.some(row => row.role !== 'link' || row.frame)) return stopped('name_not_link');
  let why = 'identity';
  for (const match of matches) {
    const found = await runtime.elementByRef(match.ref, until), element = found?.element;
    if (!element) { why = 'element'; continue; }
    let armed = false;
    try {
      if (found.role !== 'link' || found.name && found.name !== name || typeof element.clickWithAdmission !== 'function') { why = 'element_kind'; continue; }
      const ready = async point => {
        check();
        if (!pin.isCurrent() || Date.now() >= until) { why = 'pin_stale'; return false; }
        const identity = await readUntil(() => element.evaluate(linkIdentity, { origin: pin.warmOrigin, name, href, point, until }), until);
        check();
        if (typeof identity?.refused === 'string') why = identity.refused; else if (!identity) why = 'identity_unread';
        const ok = Date.now() < until && matchesRecipePin(identity, pin, name);
        if (!ok && identity && typeof identity.refused !== 'string') why = pin.region !== undefined && identity.region !== pin.region ? 'region' : 'pin_mismatch';
        return ok;
      };
      if (!await ready()) continue;
      runtime.startEffect();
      armed = true;
      // B3 (prototype): on a page of more than 10,000 elements the guarded click's pointer-capture scan cannot finish and
      // it refuses after moving the pointer, before any press (real run WRF5, family 07: the PEP index). As the engine's
      // own click does there (browser-page-surface-actions: "An unfinished scan keeps base's own click"), the base click
      // is used: its own hit check stands, the identity is read once more first, and the anchor must hold no control.
      mark?.();
      let admits = 0, scanUnfinished = false, refusedAt = 0;
      try {
        await element.clickWithAdmission(async point => { admits += 1; const ok = await ready(point); if (!ok && refusedAt === 0) refusedAt = admits; return ok; },
          { timeout: Math.max(1, until - Date.now()), noWaitAfter: true });
      } catch (error) {
        // (attack 4, finding 5; narrowed by attack 4b) This performer's own admission said no at the check BEFORE any
        // trusted input: the page re-pointed or renamed its link before the pointer moved. Nothing reached the page, so the
        // input was not sent. Both facts are required: the last admission asked was this one's refusal, and the guarded
        // click names that phase. A refusal after the pointer moved over the link is NOT "not sent": the hover reached the
        // page and what the page scheduled on it (a timed navigation, a write) goes ahead on the page left standing, so it
        // stays what it was, thrown and uncertain, like a refusal after the press or one that is not this performer's.
        if (error?.code === 'isolated_dom_admission_refused' && refusedAt === 1 && admits === 1
          && /(?:^|: )Admission changed before trusted input$/u.test(String(error?.message ?? ''))) return { ...stopped(why), press: false };
        if (error?.code !== 'isolated_dom_admission_refused' || admits !== 1 || error?.reason !== 'capture_scan_unfinished') throw error;
        scanUnfinished = true;
      }
      if (scanUnfinished) {
        if (await readUntil(() => element.evaluate(plainAnchor), until) !== true) { why = 'covered_control'; return stopped(why); }
        if (!await ready()) return stopped(why);
        await element.click({ timeout: Math.max(1, until - Date.now()), noWaitAfter: true });
      }
      acted();
      await settle();
      const effect = await readUntil(() => runtime.readEffect({ deadlineAtMs: until }), until);
      if (command.op === 'navigate') return { ok: true, page: { url: runtime.currentAddress() } };
      return { ok: true, activated: true, matched: 1, ...(effect ? { effect } : {}) };
    } finally {
      if (armed) runtime.clearEffect();
      await element.dispose().catch(() => {});
    }
  }
  return stopped(why);
}
