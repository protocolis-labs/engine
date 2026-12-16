import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';
import {
  buildNoAuthReadContextGraph, RENDERED_STATE_READBACK_OBSERVATION_SCHEMA,
  selectRenderedReadbackPhrases, validateNoAuthReadGoalContract,
} from './rendered-state-context-graph.mjs';

// Adapter for the DOMSnapshot.captureSnapshot scalar tables declared by the
// pinned playwright-core 1.60.0 protocol. This is deliberately not a browser
// driver or an authority issuer. The private runtime must acquire and bind the
// snapshot; a caller-created table cannot prove browser/native execution.
// Projection is provisional until that acquisition is qualified: DOMSnapshot
// does not expose namespaceURI, and these scalar tables alone cannot prove
// arbitrary foreign namespace membership or complete same-revision paint.
export const R3_STATIC_READBACK_STYLES = Object.freeze([
  'display', 'visibility', 'opacity', 'overflow-x', 'overflow-y', 'transform',
  'filter', 'clip-path', 'mask-image', 'mix-blend-mode', 'text-shadow',
  'box-shadow', 'content-visibility',
  'isolation', 'clip', 'backdrop-filter', 'contain', 'border-radius',
  'rotate', 'scale', 'translate', 'perspective',
  'outline-style', 'outline-width', 'outline-offset',
  'text-decoration-line', 'color', '-webkit-text-fill-color', '-webkit-text-stroke-width',
]);
export const R3_STATIC_READBACK_LIMITS = Object.freeze({
  maximumNodes: 4096, maximumStrings: 16384, maximumStringCharacters: 131072,
  maximumAttributes: 64, maximumTextBoxes: 8192, maximumFacts: 128,
  maximumPaintComparisons: 1_000_000,
});
const SHA = /^[a-f0-9]{64}$/u;
const STATIC_PARENTS = new Set(['P', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'TD', 'TH', 'DT', 'DD', 'LI', 'SPAN', 'DIV']);
const FORBIDDEN_TAGS = new Set([
  'A', 'AREA', 'BUTTON', 'INPUT', 'SELECT', 'OPTION', 'TEXTAREA', 'LABEL',
  'SUMMARY', 'DETAILS', 'IFRAME', 'FRAME', 'OBJECT', 'EMBED', 'CANVAS', 'SVG',
  'SCRIPT', 'STYLE', 'TEMPLATE', 'NOSCRIPT', 'SLOT', 'AUDIO', 'VIDEO',
  'MATH', 'FOREIGNOBJECT', 'ANNOTATION-XML',
]);
const INTERACTIVE_ROLES = new Set([
  'button', 'link', 'checkbox', 'radio', 'switch', 'slider', 'spinbutton',
  'textbox', 'combobox', 'listbox', 'option', 'menuitem', 'menuitemcheckbox',
  'menuitemradio', 'tab', 'treeitem', 'searchbox', 'scrollbar',
]);

export class BrowserKernelR3StaticReadbackError extends Error {
  constructor(code) { super(code); this.name = 'BrowserKernelR3StaticReadbackError'; this.code = code; }
}
const fail = code => { throw new BrowserKernelR3StaticReadbackError(code); };
const invalid = () => fail('browser_kernel_r3_readback_snapshot_invalid');
const bounded = () => fail('browser_kernel_r3_readback_budget_exhausted');
const digest = value => createHash('sha256').update(value).digest('hex');
function exact(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join('\0') !== [...keys].sort().join('\0')) invalid();
}
function integer(value, minimum = 0, maximum = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) invalid();
  return value;
}
function array(value, maximum, length = null) {
  if (!Array.isArray(value)) invalid();
  if (value.length > maximum) bounded();
  if (length !== null && value.length !== length) invalid();
  return value;
}
function rectangle(value) {
  array(value, 4, 4);
  if (value.some(item => !Number.isFinite(item)) || value[2] < 0 || value[3] < 0
    || !Number.isFinite(value[0] + value[2]) || !Number.isFinite(value[1] + value[3])) invalid();
  return value;
}
function inside(a, b) {
  return a[0] >= b[0] && a[1] >= b[1]
    && a[0] + a[2] <= b[0] + b[2] && a[1] + a[3] <= b[1] + b[3];
}
function overlaps(a, b) {
  return a[2] > 0 && a[3] > 0 && b[2] > 0 && b[3] > 0
    && a[0] < b[0] + b[2] && b[0] < a[0] + a[2]
    && a[1] < b[1] + b[3] && b[1] < a[1] + a[3];
}

// Private preparation data, not a namespace attestation. The runtime resolves
// these exact element identities in its own isolated world before publication.
export function prepareBrowserKernelR3StaticReadback(input) {
  // Preflight precedes every property access, including nested protocol data.
  try { canonicalJson(input); } catch { invalid(); }
  exact(input, ['goalContract', 'subjectPhrases', 'capture', 'snapshot']);
  const goal = validateNoAuthReadGoalContract(input.goalContract);
  const { capture, snapshot } = input;
  exact(capture, ['sourceProvenanceSha256', 'observationEpoch', 'viewGeneration',
    'documentGeneration', 'frameId', 'origin', 'url', 'viewport']);
  if (!SHA.test(capture.sourceProvenanceSha256 ?? '') || typeof capture.frameId !== 'string'
    || capture.frameId.length < 1 || capture.frameId.length > 256) invalid();
  for (const field of ['observationEpoch', 'viewGeneration', 'documentGeneration']) integer(capture[field], 1);
  exact(capture.viewport, ['x', 'y', 'width', 'height']);
  const viewport = rectangle([capture.viewport.x, capture.viewport.y, capture.viewport.width, capture.viewport.height]);
  if (viewport[2] <= 0 || viewport[3] <= 0) invalid();
  const predicates = [...goal.processPredicates, ...goal.outcomePredicates];
  if (predicates.some(predicate => predicate.operator !== 'exists')
    || !Array.isArray(input.subjectPhrases) || input.subjectPhrases.length < 1
    || input.subjectPhrases.length > 128) invalid();
  const allowedSubjects = new Set(predicates.map(predicate => predicate.subjectSha256));
  if (input.subjectPhrases.some(phrase => typeof phrase !== 'string'
    || phrase.length < 1 || phrase.length > 2048 || !allowedSubjects.has(digest(phrase)))) invalid();
  if (new Set(input.subjectPhrases).size !== input.subjectPhrases.length) invalid();
  exact(snapshot, ['documents', 'strings']);
  array(snapshot.documents, 1, 1);
  array(snapshot.strings, R3_STATIC_READBACK_LIMITS.maximumStrings);
  let characters = 0;
  for (const item of snapshot.strings) {
    if (typeof item !== 'string') invalid();
    characters += item.length;
  }
  if (characters > R3_STATIC_READBACK_LIMITS.maximumStringCharacters) bounded();
  const string = index => snapshot.strings[integer(index, 0, snapshot.strings.length - 1)];
  const optionalString = index => index === -1 ? '' : string(index);
  const doc = snapshot.documents[0];
  if (!doc || string(doc.frameId) !== capture.frameId || string(doc.documentURL) !== capture.url
    || doc.scrollOffsetX !== viewport[0] || doc.scrollOffsetY !== viewport[1]) invalid();
  const nodes = doc.nodes;
  if (!nodes) invalid();
  const count = array(nodes.parentIndex, R3_STATIC_READBACK_LIMITS.maximumNodes).length;
  if (count === 0) invalid();
  for (const key of ['nodeType', 'nodeName', 'nodeValue', 'backendNodeId', 'attributes']) array(nodes[key], count, count);
  const names = nodes.nodeName.map(index => string(index).toUpperCase());
  nodes.nodeValue.forEach(optionalString);
  const children = Array.from({ length: count }, () => []);
  const ancestors = Array.from({ length: count }, () => []);
  const backendIds = new Set();
  for (let index = 0; index < count; index += 1) {
    const parent = nodes.parentIndex[index];
    integer(nodes.nodeType[index], 1, 12);
    integer(nodes.backendNodeId[index], 1);
    if (backendIds.has(nodes.backendNodeId[index])) invalid();
    backendIds.add(nodes.backendNodeId[index]);
    if (index === 0) { if (parent !== -1 || nodes.nodeType[index] !== 9) invalid(); }
    else {
      integer(parent, 0, index - 1);
      children[parent].push(index);
      ancestors[index] = [parent, ...ancestors[parent]];
      if (ancestors[index].length > 128) bounded();
    }
  }
  function rareIndices(value, hasValue = false) {
    if (value === undefined) return new Set();
    exact(value, hasValue ? ['index', 'value'] : ['index']);
    array(value.index, count);
    if (hasValue) array(value.value, count, value.index.length);
    const result = new Set();
    value.index.forEach((node, offset) => {
      integer(node, 0, count - 1);
      if (result.has(node)) invalid();
      result.add(node);
      if (hasValue) string(value.value[offset]);
    });
    return result;
  }
  const clickable = rareIndices(nodes.isClickable);
  const shadow = rareIndices(nodes.shadowRootType, true);
  const pseudo = rareIndices(nodes.pseudoType, true);
  // The one-document projection does not guess iframe/composed ancestry.
  if (nodes.contentDocumentIndex !== undefined) {
    exact(nodes.contentDocumentIndex, ['index', 'value']);
    array(nodes.contentDocumentIndex.index, count, 0);
    array(nodes.contentDocumentIndex.value, count, 0);
  }
  const attributes = nodes.attributes.map(values => {
    array(values, R3_STATIC_READBACK_LIMITS.maximumAttributes * 2);
    if (values.length % 2 !== 0) invalid();
    const result = new Map();
    for (let offset = 0; offset < values.length; offset += 2) {
      const name = string(values[offset]).toLowerCase();
      if (result.has(name)) invalid();
      result.set(name, optionalString(values[offset + 1]));
    }
    return result;
  });
  const blocked = names.map((name, index) => {
    const attrs = attributes[index];
    return FORBIDDEN_TAGS.has(name) || clickable.has(index) || shadow.has(index) || pseudo.has(index)
      || attrs.has('hidden') || attrs.has('inert') || attrs.has('tabindex')
      || attrs.has('contenteditable') && attrs.get('contenteditable').toLowerCase() !== 'false'
      || attrs.get('aria-hidden')?.toLowerCase() === 'true'
      || [...attrs.keys()].some(key => key.startsWith('on'))
      || (attrs.get('role') ?? '').toLowerCase().split(/\s+/u).some(role => INTERACTIVE_ROLES.has(role));
  });
  const blockedSubtree = [...blocked];
  for (let index = count - 1; index > 0; index -= 1) {
    if (blockedSubtree[index]) blockedSubtree[nodes.parentIndex[index]] = true;
  }
  const layout = doc.layout;
  if (!layout) invalid();
  const size = array(layout.nodeIndex, count).length;
  for (const key of ['styles', 'bounds', 'text', 'paintOrders', 'textColorOpacities']) array(layout[key], size, size);
  const layoutByNode = new Map();
  const rows = layout.nodeIndex.map((node, index) => {
    integer(node, 0, count - 1);
    if (layoutByNode.has(node)) invalid();
    array(layout.styles[index], R3_STATIC_READBACK_STYLES.length, R3_STATIC_READBACK_STYLES.length);
    const style = Object.fromEntries(R3_STATIC_READBACK_STYLES.map((property, offset) => [property, string(layout.styles[index][offset])]));
    const bounds = rectangle(layout.bounds[index]);
    const paint = integer(layout.paintOrders[index]);
    const opacity = layout.textColorOpacities[index];
    if (!Number.isFinite(opacity) || opacity < 0 || opacity > 1) invalid();
    const text = optionalString(layout.text[index]);
    const row = { node, index, bounds, paint, opacity, text, style };
    layoutByNode.set(node, row);
    return row;
  });
  const boxes = doc.textBoxes;
  if (!boxes) invalid();
  const boxCount = array(boxes.layoutIndex, R3_STATIC_READBACK_LIMITS.maximumTextBoxes).length;
  for (const key of ['bounds', 'start', 'length']) array(boxes[key], boxCount, boxCount);
  const boxesByLayout = new Map();
  for (let index = 0; index < boxCount; index += 1) {
    const row = integer(boxes.layoutIndex[index], 0, size - 1);
    const box = { bounds: rectangle(boxes.bounds[index]), start: integer(boxes.start[index]), length: integer(boxes.length[index], 1) };
    if (box.start + box.length > rows[row].text.length) invalid();
    if (!boxesByLayout.has(row)) boxesByLayout.set(row, []);
    boxesByLayout.get(row).push(box);
  }
  const simple = style => ['none'].includes(style.transform) && style.filter === 'none'
    && style['clip-path'] === 'none' && style['mask-image'] === 'none'
    && style['mix-blend-mode'] === 'normal' && style['text-shadow'] === 'none'
    && style['box-shadow'] === 'none' && style['content-visibility'] === 'visible'
    && style.isolation === 'auto' && style.clip === 'auto'
    && style['backdrop-filter'] === 'none' && style.contain === 'none'
    && style['border-radius'] === '0px' && style.rotate === 'none'
    && style.scale === 'none' && style.translate === 'none' && style.perspective === 'none'
    && style['outline-style'] === 'none' && style['outline-width'] === '0px'
    && style['outline-offset'] === '0px' && style['text-decoration-line'] === 'none'
    && style.color.trim().length > 0
    && style.color.trim().replace(/\s+/gu, ' ') === style['-webkit-text-fill-color'].trim().replace(/\s+/gu, ' ')
    && style['-webkit-text-stroke-width'] === '0px';
  // Unknown nonrectangular paint anywhere may extend beyond its layout bound.
  // Do not turn such a partial geometry model into a clear-occlusion claim.
  const simpleDocument = rows.every(row => simple(row.style));
  const contextId = `ctx-${digest(capture.frameId).slice(0, 32)}`;
  const facts = [];
  const namespaceBackendNodeIds = new Set();
  let paintComparisons = 0;
  for (const row of rows) {
    const parent = nodes.parentIndex[row.node];
    if (!simpleDocument || nodes.nodeType[row.node] !== 3 || !STATIC_PARENTS.has(names[parent])
      || row.text.trim().length === 0 || blockedSubtree[parent]
      || ancestors[row.node].some(node => blocked[node]) || row.opacity !== 1) continue;
    if (ancestors[row.node].some(node => children[node].some(child => pseudo.has(child)))) continue;
    // Static parent must contain only text/comment nodes: no aggregate
    // containers or positioned descendants masquerading as a static leaf.
    if (children[parent].some(node => ![3, 8].includes(nodes.nodeType[node]))) continue;
    const lineage = [row.node, ...ancestors[row.node]].filter(node => nodes.nodeType[node] !== 9);
    if (lineage.some(node => {
      const current = layoutByNode.get(node);
      return !current || current.style.visibility !== 'visible' || current.style.opacity !== '1'
        || current.style.display === 'none' || current.style['overflow-x'] !== 'visible'
        || current.style['overflow-y'] !== 'visible';
    })) continue;
    if (row.text.length > 2048) bounded();
    const phrases = selectRenderedReadbackPhrases({ localText: row.text,
      goalSubjects: input.subjectPhrases, observedValues: [] });
    if (phrases.goalSubjects.length === 0) continue;
    const ancestorSet = new Set(ancestors[row.node]);
    const textBoxes = [...(boxesByLayout.get(row.index) ?? [])].sort((a, b) => a.start - b.start);
    let covered = 0;
    if (textBoxes.length === 0 || textBoxes.some(box => {
      const contiguous = box.start === covered;
      covered = box.start + box.length;
      return !contiguous || box.bounds[2] <= 0 || box.bounds[3] <= 0 || !inside(box.bounds, viewport)
        || !inside(box.bounds, row.bounds)
        || rows.some(other => {
          paintComparisons += 1;
          if (paintComparisons > R3_STATIC_READBACK_LIMITS.maximumPaintComparisons) bounded();
          return other.node !== row.node && !ancestorSet.has(other.node)
            && other.paint >= row.paint && overlaps(box.bounds, other.bounds);
        });
    }) || covered !== row.text.length) continue;
    if (facts.length === R3_STATIC_READBACK_LIMITS.maximumFacts) bounded();
    for (const node of ancestors[row.node]) {
      if (nodes.nodeType[node] === 1) namespaceBackendNodeIds.add(nodes.backendNodeId[node]);
    }
    facts.push({ sourceNodeId: `node-${nodes.backendNodeId[row.node]}`, contextId,
      sourceKind: 'noninteractive_text', ...phrases, visibility: 'visible', occlusion: 'clear' });
  }
  const contextGraph = buildNoAuthReadContextGraph({ goalContract: goal, observation: {
    schema: RENDERED_STATE_READBACK_OBSERVATION_SCHEMA,
    sourceProvenanceSha256: capture.sourceProvenanceSha256,
    observationEpoch: capture.observationEpoch, viewGeneration: capture.viewGeneration,
    topLevelContextId: contextId,
    contexts: [{ contextId, tabId: 'tab-main', parentContextId: null, openerContextId: null,
      openerLineage: [], frameLineage: [contextId], origin: capture.origin, url: capture.url,
      documentGeneration: capture.documentGeneration }],
    targets: [], readbackFacts: facts, deltas: [], pendingNavigationClass: 'none',
    grantsAuthority: false, browserAuthority: false,
  } });
  return Object.freeze({ contextGraph,
    namespaceBackendNodeIds: Object.freeze([...namespaceBackendNodeIds].sort((a, b) => a - b)) });
}

export function projectBrowserKernelR3StaticReadback(input) {
  return prepareBrowserKernelR3StaticReadback(input).contextGraph;
}
