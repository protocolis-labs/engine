// This factory is serialized into isolated-world readers only. No DOM marks,
// events or page-world installation: the opaque token owns no strong DOM node.
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';

function taskRefToolsSource(extractor = null) {
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const norm = value => String(value ?? '').normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const up = element => element?.parentElement ?? element?.getRootNode?.()?.host ?? null;
  const publicNode = element => {
    if (!element || element.isConnected === false) return false;
    for (let at = element; at; at = up(at)) {
      if (secret.explicit(at) || secret.classify(at) || secret.protectedField(at)
        || at.hidden || at.getAttribute?.('aria-hidden') === 'true') return false;
      const style = getComputedStyle(at);
      if (style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse' || style.opacity === '0') return false;
    }
    return true;
  };
  const eligibleNode = element => {
    if (!publicNode(element)) return false;
    for (let at = element; at; at = up(at)) {
      if (at.matches?.('nav,header,footer,aside,[role="navigation"],[role="banner"],[role="contentinfo"],dialog,[role="dialog"],[aria-modal="true"],[role="listbox"],fieldset,details')) return false;
    }
    return true;
  };
  const pathOf = element => {
    const path = [];
    let at = element;
    for (; at && at !== document.documentElement && path.length < 80;) {
      if (at.parentElement) { const parent = at.parentElement; path.push([...parent.children].indexOf(at)); at = parent; }
      else { const root = at.getRootNode?.() ?? at.parentNode; if (!root?.host) return null;
        path.push(`s${[...root.children].indexOf(at)}`); at = root.host; }
    }
    return at === document.documentElement ? path.reverse() : null;
  };
  const atPath = path => {
    if (!Array.isArray(path)) return null;
    let at = document.documentElement;
    for (const step of path) at = typeof step === 'string' && /^s\d+$/u.test(step)
      ? at?.shadowRoot?.children?.[Number(step.slice(1))] : Number.isSafeInteger(step) && step >= 0 ? at?.children?.[step] : null;
    return at ?? null;
  };
  const fingerprint = element => {
    if (!publicNode(element)) return null;
    const budget = { until: Date.now() + 30, visits: 10000, styles: 10000 };
    const words = norm(secret.redact(element, { rendered: true, separate: true, budget }));
    if (budget.visits <= 0 || budget.styles <= 0 || Date.now() >= budget.until || words.includes('[masked]')) return null;
    // Keep complete bounded text rather than a collision-prone hash. It is
    // private to this isolated world and never returned with the token.
    if (words.length > 8000) return null;
    return JSON.stringify([element.localName, element.getAttribute?.('role'), words]);
  };
  let store = globalThis.__apcTaskRefs;
  if (!store || !(store.entries instanceof Map)) {
    store = { entries: new Map(), serial: 0, nonce: globalThis.crypto?.randomUUID?.()
      ?? `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}` };
    globalThis.__apcTaskRefs = store;
  }
  if (typeof extractor === 'function' && store.extractSource !== String(extractor)) {
    // Compile the self-contained reader in the isolated global environment.
    // Keeping its TaskLook lexical closure could retain that look's DOM maps
    // beside the WeakRefs. No page-supplied code or main-world eval is used.
    store.extractSource = String(extractor);
    store.extract = new Function(`return (${store.extractSource});`)();
  }
  const membersOf = items => {
    const members = [];
    if (!items?.listAt || !Array.isArray(items.memberKeys)) return members;
    for (const path of items.listAt.paths ?? (items.listAt.path ? [items.listAt.path] : [])) {
      let holder = document.body;
      for (const index of path) holder = holder?.children?.[index];
      for (const element of holder?.children ?? []) {
        if (element.localName !== String(items.listAt.tag).toLowerCase() || !publicNode(element) || !element.getClientRects().length) continue;
        if (items.listAt.cls && !String(element.className).split(/\s+/u).includes(items.listAt.cls)) continue;
        members.push({ element, key: items.memberKeys[members.length] });
        if (members.length >= 2000) return members;
      }
    }
    return members;
  };
  const register = ({ element, value, member = null, items = null, what = null, displayOnly = false }) => {
    const mark = fingerprint(element), path = pathOf(element);
    if (!mark || !path || !norm(value) || typeof WeakRef !== 'function') return null;
    const token = `tr:${store.nonce}:${++store.serial}`;
    store.entries.set(token, { weak: new WeakRef(element), path, fingerprint: mark,
      listSig: member?.key ? items?.listSig ?? null : null, memberKey: member?.key ?? null,
      value: norm(value), what: typeof what === 'string' ? what : null,
      // Only the isolated TaskLook reader sets this private record field.
      // resolve/finish commands cannot upgrade an ordinary evidence token.
      ...(displayOnly === true ? { displayOnly: true } : {}) });
    while (store.entries.size > 240) store.entries.delete(store.entries.keys().next().value);
    return token;
  };
  const resolve = (token, value, wholeValue) => {
    const record = typeof token === 'string' ? store.entries.get(token) : null;
    if (!record || norm(value).toLowerCase() !== record.value.toLowerCase() || typeof wholeValue !== 'function') return null;
    const until = Date.now() + 150;
    let members = [];
    if (record.memberKey) {
      if (typeof store.extract !== 'function') return null;
      const fresh = store.extract({ keys: true, hrefsOf: true, links: true, limit: 12, budget: 12000, looks: true,
        ...(record.what ? { what: record.what } : {}) });
      if (fresh?.complete !== true || fresh.listSig !== record.listSig || Date.now() >= until) return null;
      members = membersOf(fresh).filter(member => member.key === record.memberKey);
      // Identical keys in a list are not an identity, even for the weak hit.
      if (members.length !== 1) return null;
    }
    const member = members[0]?.element ?? null;
    const holds = (root, element) => { for (let at = element; at; at = up(at)) if (at === root) return true; return false; };
    // A display token can frame public text in navigation or a filter panel;
    // it never grants that occurrence eligibility for a grounded verdict.
    const eligible = record.displayOnly === true ? publicNode : eligibleNode;
    const valid = (element, exact = false) => eligible(element) && Date.now() < until
      && (!member || holds(member, element)) && (!exact || fingerprint(element) === record.fingerprint)
      && wholeValue(element) === true;
    const weak = record.weak?.deref?.();
    if (valid(weak, true)) return { element: weak, member, via: 'weak' };
    const path = atPath(record.path);
    if (valid(path, true)) return { element: path, member, via: 'path' };
    const candidates = root => {
      const hits = [], roots = [root]; let visits = 0;
      for (let index = 0; index < roots.length; index++) {
        if (roots.length > 200 || Date.now() >= until) return null;
        const walker = document.createTreeWalker(roots[index], NodeFilter.SHOW_ELEMENT);
        const elements = [roots[index].nodeType === 1 ? roots[index] : null];
        for (let at = walker.nextNode(); at; at = walker.nextNode()) {
          if (++visits > 20000 || Date.now() >= until) return null;
          if (at.shadowRoot) roots.push(at.shadowRoot);
          elements.push(at);
        }
        for (const at of elements) {
          if (roots.length > 200 || Date.now() >= until) return null;
          if (at && eligible(at) && wholeValue(at) === true) hits.push(at);
        }
      }
      // The value's own deepest text region, not every containing ancestor.
      return hits.filter(at => !hits.some(other => other !== at && holds(at, other)));
    };
    if (member) {
      const hits = candidates(member);
      if (hits?.length === 1 && valid(hits[0])) return { element: hits[0], member, via: 'member' };
    }
    // The unique whole-page fallback still has to carry the original key.
    // With no member key the original full text fingerprint binds its region.
    const hits = candidates(document.body);
    if (hits?.length === 1 && valid(hits[0], !member)) return { element: hits[0], member, via: 'unique' };
    return null;
  };
  // Only the isolated reader uses this value to run the ordinary identity
  // and whole-value checks. Looking up words alone never resolves a ref.
  const valueOf = token => store.entries.get(token)?.value ?? null;
  return { register, resolve, fingerprint, pathOf, valueOf };
}
export const taskRefTools = composeSecretPageFunction(taskRefToolsSource);
