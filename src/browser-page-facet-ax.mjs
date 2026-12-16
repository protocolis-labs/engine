// Browser AX values only: never reconstruct names from DOM naming attributes.
const need = (condition, reason) => { if (!condition) throw new Error(`facet snapshot: ${reason}`); };
const whitespace = value => value.replace(/\s+/gu, ' ').trim();
const direction = /\b(?:ascending|descending|direction|reverse)\b|^(?:asc|desc|low(?:est)?\s*(?:to|-|–)\s*high(?:est)?|high(?:est)?\s*(?:to|-|–)\s*low(?:est)?)$|[↕⇅⇵]/iu;
const sort = /\b(?:sort(?:ed|ing)?|order(?:ed|ing)?|arrange|low(?:est)?\s*(?:to|-|–)\s*high(?:est)?|high(?:est)?\s*(?:to|-|–)\s*low(?:est)?|newest|oldest|latest|relevan\w*|best\s*(?:selling|sellers?|match(?:es)?)|featured|popular\w*|a\s*(?:to|-|–)\s*z|z\s*(?:to|-|–)\s*a|asc(?:ending)?|desc(?:ending)?|top\s*rated|(?:highest|best)\s*rated|cheapest|most\s*recent)\b/iu;
const staged = /^(?:apply\b|confirm\b|done$|update\b|(?:show|see|view)\s+(?:all\s+)?(?:\d+\s+)?results?\b|(?:all\s+|more\s+|show\s+|open\s+)?filters?\b|refine\b)/iu;
// Everything outside this deliberately small noninteractive set is treated as
// actionable, including future/custom roles. Browser properties override it.
const passive = new Set(['none', 'presentation', 'generic', 'StaticText', 'InlineTextBox', 'LineBreak',
  'RootWebArea', 'WebArea', 'group', 'paragraph', 'heading', 'text', 'label', 'LabelText', 'list', 'listitem',
  'section', 'region', 'main', 'navigation', 'banner', 'contentinfo', 'complementary', 'search', 'form', 'toolbar',
  'separator', 'image', 'img', 'figure', 'caption', 'article', 'document', 'emphasis', 'strong', 'time',
  'status', 'log', 'alert', 'mark', 'code', 'blockquote', 'term', 'definition']);
const property = (node, name) => node.properties?.find(one => one.name === name)?.value?.value;
const actionable = node => !passive.has(node.role.value) || property(node, 'focusable') === true
  || [true, 'plaintext', 'richtext'].includes(property(node, 'editable')) || property(node, 'settable') === true
  || node.properties?.some(one => one.name === 'actions' && one.value?.value
    || ['checked', 'pressed', 'selected', 'expanded'].includes(one.name));
function words(node, key, required = false) {
  const value = node[key];
  if (value === undefined && !required) return '';
  need(value && (typeof value.value === 'string' || key === 'value' && typeof value.value === 'number'
    && Number.isFinite(value.value)), `unreadable AX ${key}`);
  return whitespace(String(value.value));
}
function inside(node, group, doc) {
  for (let at = node; at; at = doc.nodes[at.parent]) if (at === group) return true;
  return false;
}

export async function readFacetAX(plan, groupBackendNodeId, send, cache = new Map()) {
  const group = plan.backend.get(groupBackendNodeId);
  const members = plan.doc.nodes.filter(node => [1, 3].includes(node.type) && inside(node, group, plan.doc));
  need(!members.some(node => node.frame !== undefined || ['IFRAME', 'FRAME'].includes(node.name)), 'unreadable AX group frame');
  // Partial reads are synchronous browser AX reads. Cover every captured DOM
  // node, not a hand-picked list of roles. Large subtrees use the complete
  // query instead; neither path computes accessible names in JavaScript.
  if (members.length > 160) return send('Accessibility.queryAXTree', { backendNodeId: groupBackendNodeId });
  await Promise.all(members.filter(node => !cache.has(node.backendNodeId)).map(async node => {
    const response = await send('Accessibility.getPartialAXTree', { backendNodeId: node.backendNodeId, fetchRelatives: true });
    need(Array.isArray(response?.nodes), 'unavailable partial AX tree');
    const own = response.nodes.filter(one => one.backendDOMNodeId === node.backendNodeId);
    need(own.length === 1, 'partial AX identity missing');
    cache.set(node.backendNodeId, { own: own[0], relatives: response.nodes });
  }));
  const nodes = new Map();
  // Select each requested node's own response. Ancestors returned incidentally
  // may reflect AX-cache initialization; they never replace that exact read.
  for (const member of members) {
    const { own, relatives } = cache.get(member.backendNodeId);
    nodes.set(own.nodeId, own);
    for (const node of relatives) if (node.backendDOMNodeId === undefined) nodes.set(node.nodeId, node);
  }
  return { nodes: [...nodes.values()], coverage: members.map(node => node.backendNodeId) };
}

export function validateFacetAX(plan, groupBackendNodeId, response) {
  const group = plan.backend.get(groupBackendNodeId), nodes = response?.nodes;
  need(group && plan.candidates.some(one => one.backendNodeId === groupBackendNodeId), 'AX group identity');
  need(Array.isArray(nodes) && nodes.length > 0 && nodes.length <= 200_000, 'unavailable AX subtree');
  const byId = new Map(), byBackend = new Map();
  for (const node of nodes) {
    need(node && typeof node.nodeId === 'string' && node.nodeId && !byId.has(node.nodeId)
      && typeof node.ignored === 'boolean' && typeof node.role?.value === 'string'
      && node.role.value && Array.isArray(node.childIds)
      && (node.properties === undefined || Array.isArray(node.properties)), 'incomplete AX node');
    // Partial AX reports explicitly ignored noninteractive DOM nodes as role
    // none without a computed name. That is absence, not an unreadable control.
    words(node, 'name', !(node.ignored && node.role.value === 'none' && !actionable(node)));
    words(node, 'description'); words(node, 'value');
    need(node.frameId === undefined || node.frameId === plan.doc.frameId, 'unreadable AX frame');
    byId.set(node.nodeId, node);
    if (node.backendDOMNodeId !== undefined) {
      const dom = plan.backend.get(node.backendDOMNodeId);
      need(dom && inside(dom, group, plan.doc) && !byBackend.has(node.backendDOMNodeId), 'AX backend identity');
      byBackend.set(node.backendDOMNodeId, node);
    }
  }
  const root = byBackend.get(groupBackendNodeId), picker = byBackend.get(plan.picker.backendNodeId);
  need(root && picker && !picker.ignored && ['button', 'combobox'].includes(picker.role.value), 'missing AX root or picker');
  const reached = new Set(), pending = [root];
  while (pending.length) {
    const node = pending.pop();
    need(node && !reached.has(node.nodeId), 'incomplete or cyclic AX tree'); reached.add(node.nodeId);
    for (const id of node.childIds) {
      const child = byId.get(id);
      need(child && (child.parentId === undefined || child.parentId === node.nodeId), 'incomplete AX children');
      pending.push(child);
    }
  }
  const coverage = response.coverage;
  if (coverage !== undefined) {
    const members = plan.doc.nodes.filter(node => [1, 3].includes(node.type) && inside(node, group, plan.doc));
    need(Array.isArray(coverage) && coverage.length === members.length && new Set(coverage).size === coverage.length
      && members.every(node => coverage.includes(node.backendNodeId) && byBackend.has(node.backendNodeId)), 'incomplete partial AX coverage');
  }
  // Hidden nodes explicitly requested through partial AX can be detached from
  // its exposed tree. They must still map to the captured subtree, be ignored
  // leaves and have no actionable role/properties. No live orphan is accepted.
  need(nodes.every(node => reached.has(node.nodeId) || coverage && node.ignored && node.role.value === 'none'
    && !actionable(node) && node.childIds.length === 0 && byBackend.has(node.backendDOMNodeId)), 'disconnected AX nodes');
  // queryAXTree without name/role filters promises every AX node in the
  // subtree. Cross-check rendered possible controls against the DOM capture as
  // well, so a missing branch cannot silently establish unique ownership.
  // Boxless controls (for example display:contents) render through descendants.
  // Propagate captured layout presence over the validated parent-before-child
  // tree once; never infer absence from the control's missing own layout row.
  const renderedNodes = new Set();
  for (let index = plan.doc.nodes.length - 1; index >= 0; index--) {
    const dom = plan.doc.nodes[index];
    if (!dom.layouts.length && !renderedNodes.has(dom)) continue;
    renderedNodes.add(dom);
    if (dom.parent >= 0) renderedNodes.add(plan.doc.nodes[dom.parent]);
  }
  for (const dom of plan.doc.nodes) {
    if (dom.type !== 1 || !renderedNodes.has(dom) || !inside(dom, group, plan.doc)) continue;
    need(dom.frame === undefined && !['IFRAME', 'FRAME'].includes(dom.name), 'unreadable AX group frame');
    const a = dom.attributes, ax = byBackend.get(dom.backendNodeId);
    if (dom.clickable || a.has('onclick') || ax && actionable(ax)
      || ['BUTTON', 'SELECT', 'INPUT', 'TEXTAREA', 'SUMMARY', 'A'].includes(dom.name)
      || dom.name.includes('-') || ['role', 'tabindex', 'contenteditable'].some(key => a.has(key))) {
      need(ax && !ax.ignored && actionable(ax), 'AX missing captured control');
    }
    need(!a.has('aria-sort'), 'direction affordance');
  }
  const rendered = whitespace(plan.observed.alreadyHeld.sort.current);
  for (const key of ['name', 'description', 'value']) {
    const value = words(picker, key, key === 'name');
    need(!direction.test(value) && (key !== 'name' && !value || value === rendered), 'AX picker words differ');
  }
  const ownValueText = property(picker, 'valuetext');
  if (ownValueText !== undefined) need(typeof ownValueText === 'string' && !direction.test(ownValueText)
    && (!whitespace(ownValueText) || whitespace(ownValueText) === rendered), 'AX picker value text differs');
  let hasOtherControl = false;
  for (const node of nodes) {
    if (node === picker || !actionable(node)) continue;
    // No descendants of an admitted picker can be independent controls; the
    // snapshot enforces that already. Unknown AX roles still fail on cues.
    if (node !== root && !node.ignored) hasOtherControl = true;
    const names = ['name', 'description', 'value'].map(key => words(node, key, key === 'name'));
    const valueText = property(node, 'valuetext');
    if (valueText !== undefined) { need(typeof valueText === 'string', 'unreadable AX value text'); names.push(valueText); }
    need(!names.some(value => direction.test(value) || sort.test(value)), 'AX competing sorter');
    need(!names.some(value => staged.test(value)) && property(node, 'expanded') !== true, 'AX staged affordance');
  }
  return { facts: plan.observed, hasOtherControl };
}

export function certifyFacetAX(plan, evidence) {
  need(evidence?.stable === true, 'DOM changed or stability unavailable');
  const index = plan.candidates.findIndex(one => one.backendNodeId === evidence.groupBackendNodeId);
  need(index >= 0, 'AX group missing');
  const prior = evidence.priorGroups ?? [];
  need(prior.length === index, 'incomplete AX group search');
  for (let i = 0; i < index; i++) {
    need(prior[i].backendNodeId === plan.candidates[i].backendNodeId && !plan.candidates[i].boundary
      && !validateFacetAX(plan, prior[i].backendNodeId, prior[i]).hasOtherControl, 'AX group is not nearest');
  }
  const result = validateFacetAX(plan, evidence.groupBackendNodeId, evidence);
  need(plan.candidates[index].boundary || result.hasOtherControl, 'AX group has no boundary or other control');
  return result.facts;
}
