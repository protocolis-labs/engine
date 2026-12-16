// New in-page readers only: the vendored aria engine owns discovery and ref
// identity; structural-view owns the portable projection. These functions run
// in the document's isolated world, never its main world.
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';

function structuralSnapshotSource({ version, documentKey }) {
  const engine = globalThis.__apcAriaEngine;
  if (!engine || engine.version !== version) return { missing: 'engine' };
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  // AI distillation can unwrap a container, and non-pointer fields have no
  // ref. Collect the display contract's protected values from the engine's
  // shadow-piercing selector before rendering; ref lookup alone is not a
  // privacy boundary. The values never leave this isolated world.
  const protectedValues = new Set();
  const elements = engine.kit.resolve('*');
  const protectedRoots = new Set(elements.filter(element => {
    const classified = secret.classify(element);
    return secret.explicit(element) || classified?.wholeValue || secret.protectedField(element);
  }));
  for (const element of elements) {
    let protectedElement = false;
    for (let at = element; at; at = at.parentElement ?? at.getRootNode?.()?.host ?? null) {
      if (protectedRoots.has(at)) { protectedElement = true; break; }
    }
    if (!protectedElement) continue;
    // Individual text fragments are needed when aria omits a hidden sibling
    // or unwraps a generic span. Whole textContent alone is insufficient.
    for (const raw of [element.value, element.textContent,
      ...[...element.childNodes].filter(node => node.nodeType === 3).map(node => node.nodeValue)]) {
      if (typeof raw !== 'string' || !raw.trim()) continue;
      protectedValues.add(raw);
      const normalized = raw.replace(/[\u200b\u00ad]/gu, '').trim().replace(/\s+/gu, ' ');
      if (normalized) protectedValues.add(normalized);
    }
  }
  const hidden = [...protectedValues].sort((a, b) => b.length - a.length);
  const safeText = value => {
    let text = secret.redactLabelled(value);
    for (const secretValue of hidden) text = text.split(secretValue).join('[masked]');
    return text;
  };
  const options = { mode: 'ai' };
  const snapshot = engine.ariaSnapshot.generateAriaTree(document.body ?? document.documentElement, options);
  const { json } = engine.ariaSnapshot.renderAriaTreeAsJSON(snapshot, options);
  const refs = new Map();
  for (const [ref, info] of snapshot.info) {
    const identity = info.element._ariaRef;
    if (identity?.ref === ref) refs.set(ref, { element: info.element, role: identity.role, name: identity.name });
  }
  // Reuse the same display contract as the word views. A field value remains
  // a text child, as the upstream JSON renderer specifies.
  const mask = (node, protectedParent = false) => {
    if (typeof node === 'string') return protectedParent ? '[masked]' : safeText(node);
    const element = refs.get(node.ref)?.element;
    const classified = element ? secret.classify(element) : null;
    const whole = protectedParent || (element && (secret.explicit(element) || classified?.wholeValue));
    const value = whole || (element && secret.protectedField(element, refs.get(node.ref)?.name ?? node.name ?? ''));
    if (typeof node.name === 'string') node.name = whole ? '[masked]' : safeText(node.name);
    if (typeof node.text === 'string') node.text = value ? '[masked]' : safeText(node.text);
    if (typeof node.url === 'string') node.url = safeText(node.url);
    if (typeof node.placeholder === 'string') node.placeholder = safeText(node.placeholder);
    if (node.children) node.children = node.children.map(child => mask(child, !!value));
    return node;
  };
  Object.defineProperty(globalThis, '__apcStructuralSnapshot', {
    value: { documentKey, refs }, configurable: true, writable: true, enumerable: false,
  });
  return { json: json.map(node => mask(node)), documentKey };
}

export const structuralSnapshotInDocument = composeSecretPageFunction(structuralSnapshotSource);

export function structuralElementInDocument({ documentKey, ref }) {
  const kept = globalThis.__apcStructuralSnapshot;
  const engine = globalThis.__apcAriaEngine;
  const old = kept?.documentKey === documentKey ? kept.refs.get(ref) : null;
  if (!engine || !old?.element?.isConnected || old.element.ownerDocument !== document) return null;
  // This calls the engine's role/name utilities and computeAriaRef again.
  // Its expando is updated on a changed signature; even a later scan that
  // changes the name back cannot revive the old ref.
  const current = engine.ariaSnapshot.generateAriaTree(old.element, { mode: 'ai' });
  const identity = old.element._ariaRef;
  if (current.refs.get(old.element) !== ref || identity?.role !== old.role || identity?.name !== old.name) return null;
  return old.element;
}
