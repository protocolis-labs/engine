import { taskLinksOwnerWitness, carryTaskLinksOwnerWitness } from './task-links-owner-witness.mjs';
import { admitFrames } from './pure/frame-admission.mjs';
import { localFrameIdentity } from './browser-kernel-local-frame-identity.mjs';

// A factory is registered only by the isolated-world runtime. Plain driver
// pages keep their existing path; this module never evaluates in a main world.
const factories = new WeakMap();
export function registerFrameLook(page, factory) { factories.set(page, factory); }
export function frameLook(page, until, privacyBudget = null) {
  return (privacyBudget ? factories.get(page)?.(page, until, privacyBudget) : factories.get(page)?.(page, until)) ?? null;
}

// FRAMEMAP: one new function, called once in each candidate parent document's
// isolated world per look. No signed in-page function is changed.
export function frameOwnersInDocument({ handles = false } = {}) {
  const elements = [];
  let visited = 0;
  const walk = (root, depth) => {
    if (depth > 32) return;
    for (const node of root.querySelectorAll('*')) {
      if (++visited > 100_000 || elements.length >= 512) return;
      if (/^(?:IFRAME|FRAME)$/u.test(node.tagName)) elements.push(node);
      if (node.shadowRoot) walk(node.shadowRoot, depth + 1);
    }
  };
  walk(document, 0);
  const facts = elements.map((node, index) => {
    const rect = node.getBoundingClientRect();
    const style = getComputedStyle(node);
    const scaleX = node.offsetWidth > 0 && rect.width > 0 ? rect.width / node.offsetWidth : 1;
    const scaleY = node.offsetHeight > 0 && rect.height > 0 ? rect.height / node.offsetHeight : 1;
    const shown = node.getClientRects().length > 0 && (typeof node.checkVisibility !== 'function'
      || node.checkVisibility({ visibilityProperty: true, opacityProperty: true }));
    let shownBox = { left: 0, top: 0, right: innerWidth, bottom: innerHeight };
    for (let at = node.parentElement ?? node.parentNode?.host, depth = 0; at && depth < 80;
      at = at.parentElement ?? at.parentNode?.host, depth += 1) {
      if (at === document.body || at === document.documentElement) break;
      const look = getComputedStyle(at);
      if (!/(hidden|clip|auto|scroll)/u.test(look.overflowX + ' ' + look.overflowY)) continue;
      const edge = at.getBoundingClientRect();
      shownBox = { left: Math.max(shownBox.left, edge.left), top: Math.max(shownBox.top, edge.top),
        right: Math.min(shownBox.right, edge.right), bottom: Math.min(shownBox.bottom, edge.bottom) };
    }
    const attributes = Object.fromEntries(['name', 'id', 'title', 'aria-label', 'src', 'srcdoc', 'sandbox', 'hidden']
      .map(name => [name, node.getAttribute(name)]));
    // EDGEFRAMES F7: wholly left of or above the page's scrollable area (no scroll reaches it; a honeypot's or a tracker's).
    let offPage = false;
    try {
      const ltr = !document.documentElement || getComputedStyle(document.documentElement).direction !== 'rtl';
      const sx = typeof scrollX === 'number' ? scrollX : 0, sy = typeof scrollY === 'number' ? scrollY : 0;
      offPage = rect.width > 0 && rect.height > 0 && ((ltr && rect.right + sx <= 0) || rect.bottom + sy <= 0);
    } catch { offPage = false; }
    return { index, tag: node.localName, attributes, name: attributes.name ?? '', id: attributes.id ?? '',
      title: attributes.title || attributes['aria-label'] || '', url: node.src || '',
      src: node.hasAttribute('src'), srcdoc: node.hasAttribute('srcdoc'), sandbox: node.hasAttribute('sandbox'),
      hidden: node.hidden === true, errorPage: false, shown, ...(offPage ? { offPage: true } : {}),
      box: { x: rect.x, y: rect.y, width: rect.width, height: rect.height },
      scaleX, scaleY,
      contentX: rect.x + (node.clientLeft + (parseFloat(style.paddingLeft) || 0)) * scaleX,
      contentY: rect.y + (node.clientTop + (parseFloat(style.paddingTop) || 0)) * scaleY,
      contentWidth: Math.max(0, node.clientWidth - (parseFloat(style.paddingLeft) || 0) - (parseFloat(style.paddingRight) || 0)) * scaleX,
      contentHeight: Math.max(0, node.clientHeight - (parseFloat(style.paddingTop) || 0) - (parseFloat(style.paddingBottom) || 0)) * scaleY,
      shownBox };
  });
  // Retained node references bind the facts to exact owners. Only nodes need
  // deep protocol serialization; ordinary facts travel as one JSON string.
  // The runtime never requests document or child-document trees.
  if (handles) return { facts: JSON.stringify(facts), elements };
  return facts;
}

// DOM.getDocument supplies exact Chromium frame ids on owner elements. Walk
// only this document, in querySelectorAll order; child documents are separate
// maps. Attribute equality binds the isolated array to the protocol snapshot.
export function documentFrameNodes(root, frameId, rootFrameId) {
  const findDocument = node => {
    if (node?.frameId === frameId && node.contentDocument) return node.contentDocument;
    for (const child of [...(node?.children ?? []), ...(node?.shadowRoots ?? []), ...(node?.contentDocument ? [node.contentDocument] : [])]) {
      const found = findDocument(child);
      if (found) return found;
    }
    return null;
  };
  const doc = frameId === rootFrameId ? root : findDocument(root);
  if (!doc) return null;
  const result = [];
  const walk = node => {
    if (/^(?:IFRAME|FRAME)$/u.test(node.nodeName ?? '')) {
      const attributes = {};
      for (let at = 0; at < (node.attributes?.length ?? 0); at += 2) attributes[node.attributes[at]] = node.attributes[at + 1];
      result.push({ frameId: node.frameId ?? null, backendNodeId: node.backendNodeId, attributes });
    }
    for (const child of [...(node.children ?? []), ...(node.shadowRoots ?? [])]) walk(child);
  };
  walk(doc);
  return result;
}

export function bindDocumentFrameOwners(owners, before, after) {
  if (!Array.isArray(owners) || !Array.isArray(before) || !Array.isArray(after)) return null;
  const bound = [];
  for (let index = 0; index < owners.length; index += 1) {
    const owner = owners[index], first = before[index], last = after[index];
    // A replaced advertising sibling must not discard an unchanged demo.
    // Shifted or replaced entries stay unknown individually.
    if (!first || !last || owner.index !== index || first.backendNodeId !== last.backendNodeId || first.frameId !== last.frameId) continue;
    if (Object.entries(owner.attributes).some(([name, value]) =>
      (first.attributes[name] ?? null) !== value || (last.attributes[name] ?? null) !== value)) continue;
    bound.push({ ...owner, frameId: first.frameId });
  }
  return bound;
}

// Decode the bounded protocol snapshot of facts and their exact owner nodes.
// Deep node serialization at depth zero supplies identity without transferring
// any child document. Unknown/truncated replies retain the old per-frame path.
export function decodeFrameOwnerSnapshot(snapshot, loaderId = null) {
  let remaining = 100_000;
  const validateFacts = (value, depth = 0) => {
    if (--remaining < 0 || depth > 8) throw new Error('incomplete owner facts');
    if (value === null || typeof value === 'string' || typeof value === 'boolean'
      || typeof value === 'number' && Number.isFinite(value)) return;
    if (Array.isArray(value)) {
      for (const entry of value) validateFacts(entry, depth + 1);
      return;
    }
    if (typeof value === 'object') {
      for (const entry of Object.values(value)) validateFacts(entry, depth + 1);
      return;
    }
    throw new Error('incomplete owner facts');
  };
  const decode = (entry, depth = 0) => {
    if (!entry || --remaining < 0 || depth > 8) throw new Error('incomplete owner snapshot');
    if (entry.type === 'null') return null;
    if (['string', 'boolean', 'number'].includes(entry.type) && typeof entry.value === entry.type) return entry.value;
    if (entry.type === 'array' && Array.isArray(entry.value)) return entry.value.map(value => decode(value, depth + 1));
    if (entry.type === 'object' && Array.isArray(entry.value)) return Object.fromEntries(entry.value.map(pair => {
      if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== 'string') throw new Error('incomplete owner property');
      return [pair[0], decode(pair[1], depth + 1)];
    }));
    throw new Error('incomplete owner value');
  };
  try {
    if (snapshot?.type !== 'object' || !Array.isArray(snapshot.value)) return null;
    const fields = new Map(snapshot.value);
    const field = fields.get('facts');
    let facts;
    if (field?.type === 'string') {
      // Bound parsing before allocating the JSON tree. Oversized or invalid
      // snapshots use the existing per-frame fallback, preserving coverage.
      if (typeof field.value !== 'string' || field.value.length > 4_194_304) return null;
      facts = JSON.parse(field.value);
      validateFacts(facts);
    } else facts = decode(field);
    const elements = fields.get('elements');
    if (!Array.isArray(facts) || facts.length > 512 || elements?.type !== 'array'
      || !Array.isArray(elements.value) || elements.value.length !== facts.length) return null;
    const protocol = elements.value.map(element => {
      const node = element?.type === 'node' ? element.value : null;
      if (node?.nodeType !== 1 || !/^(?:iframe|frame)$/u.test(node.localName ?? '')
        || !Number.isSafeInteger(node.backendNodeId) || typeof node.frameId !== 'string'
        || (loaderId !== null && node.loaderId !== loaderId)
        || !node.attributes || typeof node.attributes !== 'object' || Array.isArray(node.attributes)
        || Object.values(node.attributes).some(value => typeof value !== 'string')) return null;
      return { frameId: node.frameId, backendNodeId: node.backendNodeId, attributes: node.attributes };
    });
    return bindDocumentFrameOwners(facts, protocol, protocol);
  } catch { return null; }
}

// Navigation events provide a document generation even for a same-URL reload.
// One weakly held tracker per driver page; no per-look event listeners survive.
const documentGenerations = new WeakMap();
function frameDocumentState(page) {
  let state = documentGenerations.get(page);
  if (!state) {
    state = { main: 0, frames: new WeakMap(), owners: new WeakMap(), parents: new WeakMap() };
    documentGenerations.set(page, state);
    const rememberParent = current => {
      const parent = current.parentFrame?.();
      if (parent) state.parents.set(current, parent);
    };
    for (const current of page.frames?.() ?? []) rememberParent(current);
    const changed = current => {
      if (current === page.mainFrame()) {
        state.main += 1;
        state.frames = new WeakMap();
        state.owners = new WeakMap();
      } else {
        state.frames.set(current, (state.frames.get(current) ?? 0) + 1);
        // A child navigation can change src/srcdoc or error-page metadata
        // on its owner while the parent's own document remains unchanged.
        // Remember the parent for drivers that clear it before detachment.
        const parent = current.parentFrame?.() ?? state.parents.get(current);
        if (parent) {
          state.parents.set(current, parent);
          state.owners.set(parent, (state.owners.get(parent) ?? 0) + 1);
        }
      }
    };
    page.on?.('frameattached', rememberParent);
    page.on?.('framenavigated', changed);
    page.on?.('framedetached', changed);
  }
  return state;
}

export function frameDocumentGeneration(page, frame) {
  const state = frameDocumentState(page);
  const parent = frame.parentFrame?.();
  if (parent) state.parents.set(frame, parent);
  return `${state.main}:${state.frames.get(frame) ?? 0}`;
}

// STRIPECARD01431 D1: in APC's world of a ONE-LINE frame's document: whether it holds a form control (an input that is not
// hidden, a select, a textarea, an editable element, a textbox or a combobox). null: not known yet (still loading).
const ONE_LINE_PROBE_MS = 250;
function holdsFormControlInDocument() {
  try {
    if (document.querySelector('input:not([type="hidden" i]), select, textarea, [contenteditable=""], [contenteditable="true" i], [contenteditable="plaintext-only" i], [role="textbox" i], [role="combobox" i]') !== null) return true;
    return document.readyState === 'loading' ? null : false;
  } catch { return null; }
}

// EDGEFRAMES F3/R10: in APC's world of a blank frame's document: whether it already holds what was written into it.
function writtenInDocument() {
  try {
    const body = document.body;
    return document.readyState !== 'loading' && !!body && (body.childElementCount > 0 || body.isContentEditable === true
      || document.designMode === 'on' || `${body.textContent ?? ''}`.trim() !== '');
  } catch { return false; }
}

export function createFrameLook({ page, driverOf = value => value, readOwners, silent = () => false,
  fallbackOwner = async () => null, fallbackPlacement = async () => null, privacyBudget = null }) {
  const rawPage = driverOf(page);
  const keys = new Map(), byKey = new Map();
  const documents = new Map(), owners = new Map(), controlsKept = new Map(); // (controlsKept: STRIPECARD01431 D1)
  const privacyOwners = privacyBudget ? new Map() : null;
  const generation = frame => frameDocumentGeneration(rawPage, driverOf(frame));
  generation(page.mainFrame());
  const liveFrames = () => page.frames().filter(frame => frame !== page.mainFrame());
  const keyOf = frame => {
    if (!keys.has(frame)) { const key = String(keys.size); keys.set(frame, key); byKey.set(key, frame); }
    return keys.get(frame);
  };
  const tokenOf = frame => {
    const parts = [];
    for (let at = frame, depth = 0; at && depth < 8; at = at.parentFrame?.(), depth += 1) {
      // Owner inventories also depend on child document changes. Keep that
      // revision separate from the runtime's isolated-world generation.
      parts.push(`${generation(at)}:${frameDocumentState(rawPage).owners.get(driverOf(at)) ?? 0}`);
    }
    return parts.join('/');
  };
  const current = (frame, token) => !frame.isDetached?.() && tokenOf(frame) === token;
  const depthOf = frame => {
    let depth = 0;
    for (let at = frame; at && at !== page.mainFrame(); at = at.parentFrame?.()) if (++depth > 2) return depth;
    return depth;
  };
  const inventory = async parent => {
    const token = tokenOf(parent);
    let kept = documents.get(parent);
    if (kept?.token !== token) {
      kept = { token, pending: Promise.resolve().then(() => readOwners(driverOf(parent))).catch(() => null) };
      documents.set(parent, kept);
    }
    const entries = await kept.pending;
    return current(parent, token) ? entries : null;
  };
  const own = async frame => {
    const token = tokenOf(frame);
    if (!current(frame, token) || silent(frame)) return null;
    const bridge = localFrameIdentity(driverOf(frame), rawPage);
    if (bridge && !bridge.valid) return null;
    let kept = owners.get(frame);
    if (kept?.token !== token) {
      const pending = (async () => {
        if (depthOf(frame) > 2) {
          // DEEPFRAMES (17 Oct 2026): a frame below the mapped depths is asked of the driver only
          // when the frame that holds its branch (its depth-2 ancestor) is itself shown. Measured on
          // an advertisement-heavy page: 932 of 1,007 frames sat at depth 3 under slots that were not
          // shown, and every look asked the driver for each of them (509 ms per look, at the
          // admission's cap). A branch whose holder is not shown is hidden with it: no read.
          let branch = frame;
          while (branch && depthOf(branch) > 2) branch = branch.parentFrame?.();
          const branchHolder = branch ? await own(branch) : null;
          if (!current(frame, token)) return null;
          if (!branchHolder || branchHolder.shown !== true) {
            return { shown: false, hidden: true, box: null, src: false, srcdoc: false, sandbox: false, errorPage: false, name: '', title: '' };
          }
          const fallback = await fallbackOwner(frame);
          return current(frame, token) && fallback ? carryTaskLinksOwnerWitness(fallback, { ...fallback, fallback: true }) : null;
        }
        const parent = frame.parentFrame?.();
        if (!parent) return null;
        const holder = parent === page.mainFrame() ? null : await own(parent);
        if (!current(frame, token)) return null;
        if (parent !== page.mainFrame() && !holder) {
          for (let at = parent; at && at !== page.mainFrame(); at = at.parentFrame?.()) if (silent(at)) return null;
          const fallback = await fallbackOwner(frame);
          return current(frame, token) && fallback ? carryTaskLinksOwnerWitness(fallback, { ...fallback, fallback: true }) : null;
        }
        if (holder && (holder.shown === false || holder.hidden || holder.offPage === true || holder.box?.width < 20 || holder.box?.height < 10))
          return { shown: false, hidden: true, box: null, src: false, srcdoc: false, sandbox: false, errorPage: false, name: '', title: '' };
        if (holder && (holder.shown !== true || !holder.box)) return null;
        const raw = driverOf(frame);
        const exact = localFrameIdentity(raw, rawPage);
        if (exact && !exact.valid) return null;
        const entries = await inventory(parent);
        if (!current(frame, token)) return null;
        let matches = [];
        if (exact) {
          const now = localFrameIdentity(raw, rawPage);
          if (!now?.valid || now.frameId !== exact.frameId || now.parentId !== exact.parentId
            || now.frame !== exact.frame || now.parent !== exact.parent || now.page !== exact.page) return null;
          matches = entries?.filter(entry => entry.frameId === exact.frameId) ?? [];
        } else {
          const address = frame.url(), name = frame.name?.() ?? '';
          const siblings = liveFrames().filter(other => other.parentFrame?.() === parent
            && other.url() === address && (other.name?.() ?? '') === name);
          if (/^https?:/iu.test(address) && siblings.length === 1)
            matches = entries?.filter(entry => entry.url === address && entry.name === name) ?? [];
        }
        if (matches.length !== 1) {
          // The driver is the coverage inventory. An owner outside the bounded
          // DOM inventory (including closed shadow roots) retains its old path.
          const fallback = await fallbackOwner(frame);
          return current(frame, token) && fallback ? carryTaskLinksOwnerWitness(fallback, { ...fallback, fallback: true }) : null;
        }
        const entry = matches[0];
        if (holder?.fallback) {
          const fallback = await fallbackOwner(frame);
          return current(frame, token) && fallback ? carryTaskLinksOwnerWitness(fallback, { ...fallback, fallback: true }) : null;
        }
        const box = holder && entry.box ? { x: holder.contentX + entry.box.x * holder.scaleX,
          y: holder.contentY + entry.box.y * holder.scaleY,
          width: entry.box.width * holder.scaleX, height: entry.box.height * holder.scaleY } : entry.box;
        return { ...entry, box, local: entry, holder };
      })().catch(() => null);
      kept = { token, pending };
      owners.set(frame, kept);
    }
    const answer = await kept.pending;
    // Includes cached-owner reads and every sibling awaiting the shared map.
    if (privacyOwners && answer && current(frame, token) && !silent(frame)) privacyOwners.set(frame, { owner: answer, token, identity: bridge, exact: !!bridge?.valid || answer.fallback === true });
    return current(frame, token) && !silent(frame) ? answer : null;
  };
  const rows = async () => {
    const frames = liveFrames();
    for (const frame of frames) keyOf(frame);
    const entries = await Promise.all(frames.map(async frame => {
      const token = tokenOf(frame);
      const owner = silent(frame) ? null : await own(frame);
      // EDGEFRAMES F3/R10: a blank frame whose element names an address, whose document is already written (an ancestor
      // rewrote it): asked of its own document, in APC's world only (a frame of APC's isolated layer, whose evaluate runs
      // there; a driver frame is never asked); unknown stays in flight.
      let written = false;
      if (owner?.src === true && frame.url() === 'about:blank' && !silent(frame) && driverOf(frame) !== frame && typeof frame.evaluate === 'function') {
        let timer;
        written = await Promise.race([Promise.resolve().then(() => frame.evaluate(writtenInDocument)).then(value => value === true, () => false),
          new Promise(resolve => { timer = setTimeout(() => resolve(false), 1_000); timer.unref?.(); })]).finally(() => clearTimeout(timer));
      }
      // STRIPECARD01431 D1 (the routing seat, 6 Dec 2026): a ONE-LINE frame (100 wide or more, 12 to 19 high: the size
      // item 4 let in for a processor's card line) is read only when its own document holds a form control; a one-line
      // strip of words takes no slot of the look. Asked of the frame's own document, in APC's world only, once per look,
      // bounded; a document still arriving, or one that does not answer in time, is not known (null: in flight, counted
      // unread). A frame that cannot be asked gets no word (the rule then leaves it out, as before item 4).
      let controls;
      const box = owner?.box;
      if (box && box.width >= 100 && box.height >= 12 && box.height < 20 && !silent(frame) && driverOf(frame) !== frame && typeof frame.evaluate === 'function') {
        controls = null;
        if (!(frame.url() === 'about:blank' && owner.src === true && !written)) {
          // (asked once per look and document: a look that maps its frames twice, a describe's, waits for a slow frame once)
          let kept = controlsKept.get(frame);
          if (kept?.token !== token) {
            let timer;
            kept = { token, pending: Promise.race([Promise.resolve().then(() => frame.evaluate(holdsFormControlInDocument)).then(value => (typeof value === 'boolean' ? value : null), () => null),
              new Promise(resolve => { timer = setTimeout(() => resolve(null), ONE_LINE_PROBE_MS); timer.unref?.(); })]).finally(() => clearTimeout(timer)) };
            controlsKept.set(frame, kept);
          }
          controls = await kept.pending;
        }
      }
      return { key: keyOf(frame), url: frame.url(), parentKey: keys.get(frame.parentFrame?.()) ?? null,
        detached: frame.isDetached?.() === true, silent: silent(frame), owner, token, ...(written ? { written: true } : {}),
        ...(controls !== undefined ? { controls } : {}) };
    }));
    // Admission is synchronous from here: arrivals during any awaited mapping
    // are included as unread, and departures/navigation are revalidated now.
    const seen = new Set(entries.map(entry => entry.key));
    for (const frame of liveFrames()) if (!seen.has(keyOf(frame))) entries.push({ key: keyOf(frame),
      url: frame.url(), parentKey: keys.get(frame.parentFrame?.()) ?? null,
      detached: frame.isDetached?.() === true, silent: silent(frame), owner: null, token: tokenOf(frame) });
    for (const entry of entries) {
      const frame = byKey.get(entry.key);
      entry.detached = frame.isDetached?.() === true;
      entry.silent = silent(frame);
      entry.url = frame.url();
      if (!current(frame, entry.token)) entry.owner = null;
    }
    const order = owner => owner ? [...order(owner.holder), owner.index ?? Number.MAX_SAFE_INTEGER] : [];
    return entries.sort((left, right) => {
      const a = order(left.owner), b = order(right.owner);
      for (let at = 0; at < Math.min(a.length, b.length); at += 1) if (a[at] !== b[at]) return a[at] - b[at];
      return (a.length || Number.MAX_SAFE_INTEGER) - (b.length || Number.MAX_SAFE_INTEGER);
    });
  };
  const inventories = new WeakMap();
  const admission = async purpose => {
    const frames = await rows();
    const seen = new Set(frames.map(row => row.key));
    for (const frame of liveFrames()) if (!seen.has(keyOf(frame))) frames.push({ key: keyOf(frame), url: frame.url(),
      parentKey: keys.get(frame.parentFrame?.()) ?? null, detached: frame.isDetached?.() === true,
      silent: silent(frame), owner: null, token: tokenOf(frame) });
    for (const row of frames) {
      const frame = byKey.get(row.key);
      row.detached = frame.isDetached?.() === true;
      if (!current(frame, row.token)) row.owner = null;
    }
    let origin = '';
    try { origin = new URL(page.url()).origin; } catch {}
    const result = admitFrames({ main: { origin }, purpose, caps: { scopes: 6, list: 16 }, frames });
    const answer = { ...result, frames: result.read.map(key => byKey.get(key)),
      frameset: frames.some(row => row.parentKey === null && row.owner?.tag === 'frame') };
    inventories.set(answer, new Set(frames.map(row => byKey.get(row.key))));
    return answer;
  };
  const placement = async frame => {
    const token = tokenOf(frame);
    const entry = await own(frame);
    if (!current(frame, token) || !entry || entry.shown !== true) return null;
    if (entry.fallback) {
      const map = await fallbackPlacement(frame);
      return current(frame, token) ? map : null;
    }
    let map = null;
    for (let at = entry; at; at = at.holder) {
      const box = at.local ?? at;
      if (!box.shown || box.contentWidth < 1 || box.contentHeight < 1
        || Math.abs(box.scaleX - box.scaleY) > .01 * Math.max(box.scaleX, box.scaleY)) return null;
      const cut = box.shownBox;
      const clip = { left: Math.max(box.contentX, cut.left), top: Math.max(box.contentY, cut.top),
        right: Math.min(box.contentX + box.contentWidth, cut.right), bottom: Math.min(box.contentY + box.contentHeight, cut.bottom) };
      if (!map) map = { x0: box.contentX, y0: box.contentY, scaleX: box.scaleX, scaleY: box.scaleY, clip };
      else {
        const carried = { left: box.contentX + map.clip.left * box.scaleX, top: box.contentY + map.clip.top * box.scaleY,
          right: box.contentX + map.clip.right * box.scaleX, bottom: box.contentY + map.clip.bottom * box.scaleY };
        map = { x0: box.contentX + map.x0 * box.scaleX, y0: box.contentY + map.y0 * box.scaleY,
          scaleX: map.scaleX * box.scaleX, scaleY: map.scaleY * box.scaleY,
          clip: { left: Math.max(clip.left, carried.left), top: Math.max(clip.top, carried.top),
            right: Math.min(clip.right, carried.right), bottom: Math.min(clip.bottom, carried.bottom) } };
      }
    }
    return map;
  };
  const unreadSince = admitted => {
    const inventory = inventories.get(admitted);
    return inventory ? liveFrames().filter(frame => !frame.isDetached?.() && !inventory.has(frame)).length : 0;
  };
  const ownerPrivacy = frame => {
    const chain = [], seen = new Set();
    let at = frame;
    for (; at && at !== page.mainFrame() && chain.length < 8; at = at.parentFrame?.()) {
      if (seen.has(at)) return { state: 'unknown', complete: false, valid: () => false };
      seen.add(at);
      const held = privacyOwners?.get(at);
      if (!held || !held.exact || !current(at, held.token)) return { state: 'unknown', complete: false, valid: () => false };
      chain.push({ frame: at, ...held, witness: taskLinksOwnerWitness(held.owner.local ?? held.owner) });
    }
    const main = page.mainFrame(), mainToken = tokenOf(main);
    const complete = at === main && chain.length > 0 && chain.every(row => row.witness.complete);
    const state = chain.some(row => row.witness.state === 'blocked') ? 'blocked'
      : complete && chain.every(row => row.witness.state === 'public') ? 'public' : 'unknown';
    const bound = row => {
      if (silent(row.frame) || !page.frames().includes(row.frame)) return false;
      const now = localFrameIdentity(driverOf(row.frame), rawPage), held = row.identity;
      if (now && !now.valid) return false;
      return !held || now?.valid === true && now.frameId === held.frameId && now.parentId === held.parentId
        && now.frame === held.frame && now.parent === held.parent && now.page === held.page;
    };
    return { state, complete, valid: () => privacyBudget?.valid() === true && page.mainFrame() === main
      && rawPage.isClosed?.() !== true && current(main, mainToken) && chain.every(row => bound(row) && current(row.frame, row.token)
        && row.frame.parentFrame?.() === (chain[chain.indexOf(row) + 1]?.frame ?? main)) };
  };
  return { admission, owner: own, placement, generation: tokenOf, unreadSince, ...(privacyOwners ? { ownerPrivacy } : {}) };
}
