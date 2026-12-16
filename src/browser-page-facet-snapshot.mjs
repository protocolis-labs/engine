// PEROP30: one immutable CDP DOMSnapshot is the paint/value authority.
// Browser-computed AX names are exclusion evidence from its mutation-guarded sequence.
import { certifyFacetAX } from './browser-page-facet-ax.mjs';
export { validateFacetAX } from './browser-page-facet-ax.mjs';
// No DOM objects, clocks, driver calls or page code enter this verifier.
export const FACET_SNAPSHOT_STYLES = Object.freeze([
  'opacity', 'filter', 'backdrop-filter', 'mask', 'mask-image', 'clip-path', 'transform',
  'scale', 'rotate', 'translate', 'zoom',
  'visibility', 'content-visibility', 'display', 'color', '-webkit-text-fill-color',
  '-webkit-text-security', 'font-size', 'text-indent', 'overflow-x', 'overflow-y',
  'background-color', 'background-image', 'clip',
  ...['top', 'right', 'bottom', 'left'].flatMap(side =>
    [`border-${side}-width`, `border-${side}-style`, `border-${side}-color`]),
]);
const need = (condition, reason) => { if (!condition) throw new Error(`facet snapshot: ${reason}`); };
const norm = value => value.normalize('NFKC').replace(/\s+/gu, ' ').trim();
const equal = (a, b) => typeof a === 'string' && typeof b === 'string' && norm(a).toLowerCase() === norm(b).toLowerCase();
const number = value => typeof value === 'string' && /^[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/iu.test(value) ? Number(value) : NaN;
const pixels = value => typeof value === 'string' && value.endsWith('px') ? number(value.slice(0, -2)) : NaN;
function alpha(value) {
  const parts = /^rgba?\(([^()]*)\)$/u.exec(value ?? '')?.[1].split(',').map(s => number(s.trim()));
  need(parts && [3, 4].includes(parts.length) && parts.every(Number.isFinite)
    && parts.slice(0, 3).every(n => n >= 0 && n <= 255), 'unreadable color');
  const a = parts.length === 3 ? 1 : parts[3];
  need(a >= 0 && a <= 1, 'unreadable alpha'); return a;
}
function rect(value, positive = true) {
  need(Array.isArray(value) && value.length === 4 && value.every(Number.isFinite)
    && value[2] >= 0 && value[3] >= 0 && (!positive || value[2] > 0 && value[3] > 0), 'unreadable rectangle');
  return value;
}
const inside = (a, b) => a[0] >= b[0] && a[1] >= b[1] && a[0] + a[2] <= b[0] + b[2] && a[1] + a[3] <= b[1] + b[3];
const intersects = (a, b) => a[0] < b[0] + b[2] && a[0] + a[2] > b[0] && a[1] < b[1] + b[3] && a[1] + a[3] > b[1];
function transform(value) {
  if (value === 'none') return;
  const values = /^matrix\(([^()]*)\)$/u.exec(value ?? '')?.[1].split(',').map(s => number(s.trim()));
  need(values?.length === 6 && values.every(Number.isFinite)
    && Number.isFinite(values[0] * values[3] - values[1] * values[2])
    && values[0] * values[3] - values[1] * values[2] !== 0, 'unreadable or degenerate transform');
}

function decode(snapshot) {
  need(Array.isArray(snapshot?.strings) && snapshot.strings.every(s => typeof s === 'string')
    && Array.isArray(snapshot.documents) && snapshot.documents.length > 0, 'missing tables');
  const string = index => {
    if (index === -1) return ''; // CDP's explicit absent-string sentinel.
    need(Number.isSafeInteger(index) && index >= 0 && index < snapshot.strings.length, 'unreadable string');
    return snapshot.strings[index];
  };
  const backend = new Map();
  const docs = snapshot.documents.map((doc, documentIndex) => {
    const n = doc.nodes, l = doc.layout, t = doc.textBoxes, count = n?.nodeType?.length;
    need(Number.isSafeInteger(count) && count > 0 && count <= 200_000, 'unreadable nodes');
    for (const key of ['parentIndex', 'nodeType', 'nodeName', 'nodeValue', 'backendNodeId', 'attributes'])
      need(Array.isArray(n[key]) && n[key].length === count, `node column ${key}`);
    need(n.nodeType[0] === 9 && n.parentIndex[0] === -1, 'document root');
    const nodes = n.nodeType.map((type, index) => {
      const parent = n.parentIndex[index];
      need(Number.isSafeInteger(parent) && (index === 0 || parent >= 0 && parent < index), 'node ancestry');
      need(Number.isSafeInteger(n.backendNodeId[index]) && n.backendNodeId[index] > 0, 'backend identity');
      const attrs = n.attributes[index];
      need(Array.isArray(attrs) && attrs.length % 2 === 0, 'attributes');
      const attributes = new Map();
      for (let k = 0; k < attrs.length; k += 2) {
        const key = string(attrs[k]); need(!attributes.has(key), 'duplicate attribute'); attributes.set(key, string(attrs[k + 1]));
      }
      const node = { index, type, parent, name: string(n.nodeName[index]).toUpperCase(), value: string(n.nodeValue[index]),
        attributes, backendNodeId: n.backendNodeId[index], documentIndex, children: [], layouts: [] };
      need(!backend.has(node.backendNodeId), 'duplicate backend identity'); backend.set(node.backendNodeId, node);
      return node;
    });
    for (const node of nodes.slice(1)) nodes[node.parent].children.push(node);
    const rare = (data, visit, withValue = false) => {
      if (data === undefined) return;
      need(Array.isArray(data.index) && (!withValue || Array.isArray(data.value) && data.value.length === data.index.length), 'rare column');
      const seen = new Set();
      data.index.forEach((i, k) => {
        need(Number.isSafeInteger(i) && i >= 0 && i < count && !seen.has(i), 'rare node'); seen.add(i); visit(nodes[i], data.value?.[k]);
      });
    };
    rare(n.isClickable, node => { node.clickable = true; });
    rare(n.shadowRootType, (node, value) => { node.shadow = string(value); }, true);
    rare(n.pseudoType, (node, value) => { node.pseudo = string(value); }, true);
    rare(n.contentDocumentIndex, (node, value) => {
      need(Number.isSafeInteger(value) && value > documentIndex && value < snapshot.documents.length, 'unreadable frame'); node.frame = value;
    }, true);
    const layouts = l?.nodeIndex?.length;
    need(Number.isSafeInteger(layouts), 'layout table');
    for (const key of ['styles', 'bounds', 'text', 'paintOrders', 'clientRects'])
      need(Array.isArray(l[key]) && l[key].length === layouts, `layout column ${key}`);
    const rows = l.nodeIndex.map((index, rowIndex) => {
      need(Number.isSafeInteger(index) && index >= 0 && index < count, 'layout node');
      const node = nodes[index], styles = l.styles[rowIndex];
      need(Array.isArray(styles) && (node.type === 9 && styles.length === 0 || styles.length === FACET_SNAPSHOT_STYLES.length), 'style columns');
      const style = Object.fromEntries(styles.map((value, k) => [FACET_SNAPSHOT_STYLES[k], string(value)]));
      const order = l.paintOrders[rowIndex]; need(Number.isSafeInteger(order) && order >= 0, 'paint order');
      const row = { node, style, order, box: rect(l.bounds[rowIndex], false), client: l.clientRects[rowIndex], text: string(l.text[rowIndex]), boxes: [] };
      need(Array.isArray(row.client) && (row.client.length === 0 || rect(row.client, false)), 'client rectangle');
      node.layouts.push(row); return row;
    });
    const boxes = t?.layoutIndex?.length; need(Number.isSafeInteger(boxes), 'text table');
    for (const key of ['bounds', 'start', 'length']) need(Array.isArray(t[key]) && t[key].length === boxes, `text column ${key}`);
    t.layoutIndex.forEach((index, k) => {
      need(Number.isSafeInteger(index) && index >= 0 && index < rows.length, 'text layout');
      const start = t.start[k], length = t.length[k], row = rows[index];
      need(Number.isSafeInteger(start) && start >= 0 && Number.isSafeInteger(length) && length > 0
        && start + length <= row.text.length, 'text offsets');
      row.boxes.push({ box: rect(t.bounds[k]), start, length });
    });
    need(Number.isFinite(doc.scrollOffsetX) && Number.isFinite(doc.scrollOffsetY), 'scroll offset');
    const root = nodes.find(node => node.type === 1 && node.name === 'HTML' && node.parent === 0);
    need(root?.layouts.length === 1, 'viewport root');
    const client = rect(root.layouts[0].client);
    const viewport = [doc.scrollOffsetX, doc.scrollOffsetY, client[2], client[3]];
    return { nodes, rows, viewport, url: string(doc.documentURL), frameId: string(doc.frameId) };
  });
  return { docs, backend };
}
const descendants = node => { const all = []; const pending = [...node.children].reverse(); while (pending.length) { const next = pending.pop(); all.push(next); pending.push(...next.children.toReversed()); } return all; };
const layoutOf = node => { need(node.layouts.length === 1, 'missing or ambiguous layout'); return node.layouts[0]; };
function visible(style, text = false) {
  need(Number.isFinite(number(style.opacity)) && number(style.opacity) > 0, 'opacity');
  for (const key of ['filter', 'backdrop-filter', 'mask', 'mask-image', 'clip-path']) need(style[key] === 'none', key);
  need(style.visibility === 'visible' && style['content-visibility'] === 'visible' && style.display && style.display !== 'none', 'visibility');
  need(style.clip === 'auto', 'legacy clip'); transform(style.transform);
  for (const key of ['scale', 'rotate', 'translate']) need(style[key] === 'none', key);
  need(number(style.zoom) === 1, 'zoom');
  if (text) need(alpha(style.color) > 0 && alpha(style['-webkit-text-fill-color']) > 0
    && style['-webkit-text-security'] === 'none' && pixels(style['font-size']) > 0 && pixels(style['text-indent']) === 0, 'text paint');
}
function clientBox(row) {
  // Client offsets are untransformed local geometry. Do not combine them
  // with transformed absolute bounds without a complete coordinate mapping.
  need(row.style.transform === 'none', 'transformed clipping geometry');
  const c = rect(row.client);
  return [row.box[0] + c[0], row.box[1] + c[1], c[2], c[3]];
}
function paints(row) {
  const s = row.style;
  if (alpha(s['background-color']) > 0) return true;
  need(typeof s['background-image'] === 'string' && s['background-image'], 'background image');
  if (s['background-image'] !== 'none') return true;
  for (const side of ['top', 'right', 'bottom', 'left']) {
    const width = pixels(s[`border-${side}-width`]), style = s[`border-${side}-style`];
    need(Number.isFinite(width) && width >= 0 && typeof style === 'string' && style, 'border');
    const color = alpha(s[`border-${side}-color`]);
    if (width > 0 && !['none', 'hidden'].includes(style) && color > 0) return true;
  }
  return !!norm(row.text) || row.node.children.some(node => node.type === 3 && norm(node.value))
    || ['IMG', 'VIDEO', 'CANVAS', 'IFRAME', 'SVG', 'INPUT'].includes(row.node.name);
}

function backgroundBehind(cover, text, doc, box) {
  // Equal paint indices do not order siblings. An actual ancestor's background
  // is behind its descendant; borders, replaced content and other words are
  // not covered by that exception. Own text is represented by its text row.
  let ancestor = doc.nodes[text.node.parent];
  while (ancestor && ancestor.type !== 9 && ancestor !== cover.node) ancestor = doc.nodes[ancestor.parent];
  if (ancestor !== cover.node || cover.node.type !== 1 || cover.order > text.order) return false;
  if (norm(cover.text) || ['IMG', 'VIDEO', 'CANVAS', 'IFRAME', 'SVG', 'INPUT'].includes(cover.node.name)) return false;
  for (const child of cover.node.children) if (child.type === 3 && norm(child.value) && child !== text.node) {
    const sibling = layoutOf(child);
    if (sibling.boxes.length === 0 || sibling.boxes.some(part => intersects(part.box, box))) return false;
  }
  const style = { ...cover.style, 'background-color': 'rgba(0, 0, 0, 0)', 'background-image': 'none' };
  for (const side of ['top', 'right', 'bottom', 'left']) {
    const width = pixels(style[`border-${side}-width`]);
    need(Number.isFinite(width) && width >= 0, 'ancestor border');
    const [x, y, w, h] = cover.box;
    const strip = side === 'top' ? [x, y, w, width] : side === 'bottom' ? [x, y + h - width, w, width]
      : side === 'left' ? [x, y, width, h] : [x + w - width, y, width, h];
    if (width === 0 || !intersects(strip, box)) style[`border-${side}-width`] = '0px';
  }
  // Reuse the painter classifier with only the proven background and the
  // contributor's separately represented text removed.
  return !paints({ ...cover, style,
    node: { ...cover.node, children: [] } });
}

function certifyControl(doc, control, initial) {
  const row = layoutOf(control), ownBox = rect(row.box);
  need(inside(ownBox, doc.viewport), 'control viewport');
  const all = descendants(control), attrs = control.attributes;
  for (let node = control; node.type !== 9; node = doc.nodes[node.parent]) {
    need(node && node.type === 1 && (!node.shadow || ['open', 'closed'].includes(node.shadow)) && !node.pseudo, 'unsupported ancestry');
    need(!['FORM', 'DIALOG', 'SLOT'].includes(node.name) && !node.attributes.has('form')
      && !['dialog', 'switch'].includes(node.attributes.get('role')) && node.attributes.get('aria-modal') !== 'true'
      && !node.attributes.has('inert') && !node.attributes.has('hidden'), 'staged control');
    visible(layoutOf(node).style);
  }
  need(!attrs.has('disabled') && attrs.get('aria-disabled') !== 'true', 'disabled control');
  need(control.name !== 'SELECT' && initial.kind === 'menu' && initial.picker === true
    && (control.name === 'BUTTON' && (!attrs.has('role') || attrs.get('role') === 'button') || ['button', 'combobox'].includes(attrs.get('role')))
    && (attrs.get('aria-haspopup') === 'listbox' || attrs.get('role') === 'combobox' && !attrs.has('aria-haspopup'))
    && attrs.get('aria-expanded') === 'false' && !attrs.has('aria-controls') && !attrs.has('aria-owns'), 'picker state');
  // Flattened snapshots expose membership, not every nested shadow boundary.
  // An inherited native button with direct text is unambiguous; richer shadow
  // content remains outside this shortcut. Native buttons cannot host a root.
  need(!control.shadow || control.name === 'BUTTON' && all.every(node => [3, 8].includes(node.type)), 'ambiguous shadow content');
  for (const node of all) need(node.shadow === control.shadow && !node.pseudo && (node.type === 3 || node.type === 8 || node.type === 1
    && !['BUTTON', 'SELECT', 'INPUT', 'TEXTAREA', 'SUMMARY', 'SLOT', 'A'].includes(node.name)
    && !['role', 'tabindex', 'contenteditable', 'aria-checked', 'aria-selected', 'aria-pressed'].some(key => node.attributes.has(key))), 'nested control');
  const siblings = doc.nodes[control.parent].children, next = siblings.slice(siblings.indexOf(control) + 1).find(node => node.type === 1);
  need(!next || next.children.length === 0, 'populated adjacent menu');
  const contributors = all.filter(node => node.type === 3 && norm(node.value));
  const words = norm(contributors.map(node => layoutOf(node).text).join(''));
  need(words && equal(words, initial.current), 'picker words changed');
  const projection = { kind: 'menu', picker: true, label: words, current: words, options: [], expanded: false };
  need(contributors.length > 0, 'no contributors');
  for (const node of contributors) {
    const text = layoutOf(node);
    need(equal(text.text, node.value) && text.boxes.length > 0, 'unreadable text');
    visible(text.style, true);
    const covered = new Uint8Array(text.text.length);
    for (const part of text.boxes) {
      covered.fill(1, part.start, part.start + part.length);
      need(inside(part.box, doc.viewport) && inside(part.box, ownBox), 'text outside control or viewport');
      for (let ancestor = doc.nodes[node.parent]; ancestor.type !== 9; ancestor = doc.nodes[ancestor.parent]) {
        const parent = layoutOf(ancestor); visible(parent.style);
        // A transformed ancestor also transforms every descendant client box.
        // The contract allows conservative rejection of unsupported geometry.
        need(parent.style.transform === 'none', 'transformed text ancestry');
        for (const [axis, offset] of [['overflow-x', 0], ['overflow-y', 1]]) {
          const overflow = parent.style[axis]; need(['visible', 'hidden', 'clip', 'scroll', 'auto'].includes(overflow), 'overflow');
          if (overflow === 'visible') continue;
          const clip = clientBox(parent);
          need(part.box[offset] >= clip[offset] && part.box[offset] + part.box[offset + 2] <= clip[offset] + clip[offset + 2], 'clipped text');
        }
      }
      for (const cover of doc.rows) if (cover.node !== node && cover.order >= text.order && intersects(cover.box, part.box))
        need(!paints(cover) || backgroundBehind(cover, text, doc, part.box), 'covered text');
    }
    for (let i = 0; i < text.text.length; i++) need(/\s/u.test(text.text[i]) || covered[i] === 1, 'incomplete text boxes');
  }
  return { ...projection, shown: true, identityComplete: true, currentComplete: true };
}

export function prepareFacetSnapshot(snapshot, bindings, facts) {
  const { docs, backend } = decode(snapshot);
  need(facts?.alreadyHeld && Array.isArray(bindings) && bindings.length > 0 && bindings.length <= 128, 'bindings');
  const initialFacts = facts.alreadyHeld;
  const observed = { groups: [], complete: true, url: docs[0].url, snapshotCertified: true,
    // A visibility snapshot does not certify the earlier scanner's discovery
    // inventory. Keep that lack of a completeness claim explicit in the reply.
    inventory: { complete: false, containers: [], scan: { complete: false, exhaustive: false, scope: 'unknown' } } };
  need(bindings.length === 1 && bindings[0].groupIndex === -1, 'picker-only binding');
  const control = backend.get(bindings[0].backendNodeId), initial = initialFacts.sort;
  need(control && control.documentIndex === 0, 'unreadable control frame');
  need(control.name !== 'SELECT' && initial?.kind === 'menu' && initial.picker === true, 'picker-only control');
  need(!docs[0].nodes.some(node => node.name === 'SLOT' || node.shadow && node.shadow !== 'open'), 'unreadable mutation ancestry');
  const candidates = [];
  for (let node = docs[0].nodes[control.parent]; node && node.type !== 9; node = docs[0].nodes[node.parent]) {
    const boundary = ['FORM', 'SECTION', 'SEARCH', 'MAIN', 'NAV', 'HEADER', 'FOOTER', 'ASIDE', 'BODY', 'HTML'].includes(node.name)
      || ['form', 'toolbar', 'search', 'region', 'landmark', 'main', 'navigation', 'banner', 'contentinfo', 'complementary'].includes(node.attributes.get('role'));
    candidates.push({ backendNodeId: node.backendNodeId, boundary });
    if (boundary) break;
  }
  need(candidates.length > 0 && candidates.length <= 64, 'unreadable group ancestry');
  observed.sort = certifyControl(docs[0], control, initial);
  return { observed: { ...facts, alreadyHeld: observed }, picker: control, doc: docs[0], backend, candidates };
}

export function certifyFacetSnapshot(snapshot, bindings, facts, evidence) {
  return certifyFacetAX(prepareFacetSnapshot(snapshot, bindings, facts), evidence);
}
