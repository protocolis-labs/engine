// Pure structural-view rules: JSON in, JSON out, no DOM, I/O, driver, clock or retained state.
// See structural-view.spec.md and tests/vectors/structural-view.vectors.json for the portable contract.

const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const own = (value, key) => Object.hasOwn(value, key);
const prefixOK = value => typeof value === 'string' && /^(?:f[1-9]\d*)?$/u.test(value);
const refOK = value => typeof value === 'string' && /^(?:f[1-9]\d*)?e[1-9]\d*$/u.test(value);
const tokenOK = value => typeof value === 'string' && /^[a-z][a-z0-9-]*$/u.test(value);
const WRAPPERS = new Set(['fragment', 'generic', 'none', 'presentation']);
const LANDMARKS = new Set(['banner', 'complementary', 'contentinfo', 'form', 'main', 'navigation', 'region', 'search']);
const TEXT = new Set(['text', 'paragraph', 'blockquote', 'caption', 'code', 'definition', 'term', 'note']);
const INDENT = new Set(['list', 'listitem', 'row', 'rowgroup', 'table', 'grid', 'tree', 'treeitem']);

// Display cleaning does not normalize a name or interpret a mask. Quotes/backslashes are escaped by JSON.stringify.
const clean = value => value.replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, '');
const space = value => value.replace(/\s+/gu, ' ').trim();
const textName = node => node.name ?? '';
const keyed = node => typeof node.key === 'string';
const treeOf = nodes => nodes.length === 1 ? nodes[0] : { role: 'fragment', children: nodes };

function validNode(node) {
  return object(node) && tokenOK(node.role)
    && (!own(node, 'name') || typeof node.name === 'string')
    && (!own(node, 'key') || (typeof node.key === 'string' && node.key.length > 0))
    && (!own(node, 'ref') || refOK(node.ref))
    && ['url', 'value'].every(key => !own(node, key) || typeof node[key] === 'string')
    && (!own(node, 'states') || (Array.isArray(node.states) && node.states.every(state => typeof state === 'string')))
    && (!own(node, 'box') || (object(node.box)
      && ['x', 'y', 'width', 'height'].every(key => Number.isFinite(node.box[key]))
      && node.box.width >= 0 && node.box.height >= 0))
    && (!own(node, 'children') || (Array.isArray(node.children) && node.children.every(validNode)));
}

function copyNode(node, children = node.children?.map(child => copyNode(child))) {
  const result = { role: node.role };
  for (const key of ['name', 'key', 'ref', 'url', 'value']) if (own(node, key)) result[key] = node[key];
  if (node.states) result.states = [...node.states];
  if (node.box) result.box = { ...node.box };
  if (children?.length) result.children = children;
  return result;
}

function optionsOf(options = {}) {
  if (!object(options)) return { error: 'bad_options' };
  const result = { interactive: true, query: null, limit: 100, offset: 0, text: false, retain: false, maxChars: 6000, ...options };
  if (typeof result.interactive !== 'boolean' || typeof result.text !== 'boolean' || typeof result.retain !== 'boolean'
    || (result.query !== null && typeof result.query !== 'string')
    || !Number.isSafeInteger(result.limit) || result.limit < 1
    || !Number.isSafeInteger(result.offset) || result.offset < 0 || (result.retain && result.offset > 400)
    || !Number.isSafeInteger(result.maxChars) || result.maxChars < 0) return { error: 'bad_options' };
  result.limit = Math.min(400, result.limit);
  return result;
}

function framesOK(frames) {
  return Array.isArray(frames) && new Set(frames.map(frame => frame?.prefix)).size === frames.length
    && frames.every(frame => object(frame) && prefixOK(frame.prefix)
      && (frame.name === null || typeof frame.name === 'string') && validNode(frame.tree));
}

// Flatten only dispensable wrappers; an identity, state, URL or value makes a wrapper meaningful.
function dispensable(node) {
  return !keyed(node) && !node.ref && !space(clean(textName(node))) && !node.states?.length
    && !own(node, 'url') && !own(node, 'value');
}

function plainText(node) {
  return node.role === 'text' && !keyed(node) && !node.ref && !node.states?.length
    && !node.children?.length && !own(node, 'url') && !own(node, 'value');
}

function mergeText(nodes) {
  const result = [];
  for (const node of nodes) {
    const last = result.at(-1);
    if (last && plainText(last) && plainText(node)) last.name = space(`${textName(last)} ${textName(node)}`);
    else result.push(node);
  }
  return result;
}

// A lone plain text child that only repeats its parent's name (a link whose text is its name) says nothing the
// parent's line does not; DevTools-style trees carry one under most named controls.
function echoesParent(node, children) {
  if (children.length !== 1 || !plainText(children[0])) return false;
  const name = space(clean(textName(node)));
  return name !== '' && space(clean(textName(children[0]))) === name;
}

function pruneNodes(node) {
  const children = mergeText((node.children ?? []).flatMap(pruneNodes));
  // A plain text run with no visible words (a no-break space, a formatting mark) is not a line.
  if (plainText(node) && !children.length && space(clean(textName(node))) === '') return [];
  const result = copyNode(node, echoesParent(node, children) ? [] : children);
  if (dispensable(result) && (WRAPPERS.has(result.role) || (result.role === 'group' && (result.children?.length ?? 0) <= 1))) return result.children ?? [];
  return [result];
}

export function prune(input) {
  if (!validNode(input?.tree)) return { error: 'bad_input' };
  return { tree: treeOf(pruneNodes(input.tree)) };
}

// Default Unicode case folding, with compatibility normalization on either side. Per-code-point casing avoids
// context-sensitive final sigma. Dotless i stays distinct; sharp S expands; Cherokee folds to uppercase.
function fold(value) {
  const folded = Array.from(value.normalize('NFKC'), char => {
    if (char === '\u0131') return char;
    if (char === '\u1e9e') return 'ss';
    if (/[\u13a0-\u13ff\uab70-\uabbf]/u.test(char)) return char.toUpperCase();
    return char.toUpperCase().toLowerCase();
  }).join('');
  return space(folded.normalize('NFKC'));
}

function inlineText(node) {
  return (node.children ?? []).filter(plainText).map(textName).join(' ');
}

function filterNode(node, options, words) {
  const eligible = !options.interactive || keyed(node) || node.role === 'heading'
    || LANDMARKS.has(node.role) || (options.text && TEXT.has(node.role));
  const haystack = fold(`${node.role} ${textName(node)} ${inlineText(node)}`);
  const matches = eligible && words.every(word => haystack.includes(word));
  const children = (node.children ?? []).flatMap(child => matches && node.role === 'generic' && keyed(node) && !textName(node) && plainText(child)
    ? [{ role: 'text', name: Array.from(clean(textName(child))).slice(0, 120).join('') }]
    : filterNode(child, options, words));
  if (!matches && !children.length) return [];
  const result = copyNode(node, children);
  // A paragraph with only text runs is one block, not a block plus duplicate text lines. Match before clipping.
  if (TEXT.has(node.role) && !keyed(node)) {
    const sourceChildren = node.children ?? [];
    if (sourceChildren.length && sourceChildren.every(plainText)) {
      result.name = space([textName(node), ...sourceChildren.map(textName)].filter(Boolean).join(' '));
      delete result.children;
    }
    if (own(result, 'name')) result.name = Array.from(clean(result.name)).slice(0, 120).join('');
  }
  return [result];
}

export function filter(input) {
  if (!validNode(input?.tree)) return { error: 'bad_input' };
  const options = optionsOf(input.options);
  if (options.error) return options;
  const query = fold(options.query ?? '');
  const tree = treeOf(filterNode(input.tree, options, query ? query.split(' ') : []));
  return prune({ tree });
}

// The storage key is a JSON tuple: frame, producer identity, exact role, exact name. Values remain ref strings.
// A changed signature replaces the entry for that frame/producer; an old name never resurrects an old ref.
function readTable(table = { keys: {}, next: 1 }) {
  if (!object(table) || !object(table.keys) || !Number.isSafeInteger(table.next) || table.next < 1) return null;
  const entries = [];
  const identities = new Set();
  const numbers = new Set();
  for (const [key, ref] of Object.entries(table.keys)) {
    let tuple;
    try { tuple = JSON.parse(key); } catch { return null; }
    if (!Array.isArray(tuple) || tuple.length !== 4 || !prefixOK(tuple[0]) || typeof tuple[1] !== 'string'
      || !tuple[1] || !tokenOK(tuple[2]) || typeof tuple[3] !== 'string' || JSON.stringify(tuple) !== key
      || !refOK(ref) || !ref.startsWith(`${tuple[0]}e`)) return null;
    const number = Number(ref.slice(tuple[0].length + 1));
    const identity = JSON.stringify(tuple.slice(0, 2));
    if (!Number.isSafeInteger(number) || number >= table.next || numbers.has(number) || identities.has(identity)) return null;
    identities.add(identity);
    numbers.add(number);
    entries.push({ key, ref, identity });
  }
  return { entries, next: table.next };
}

export function assign(input) {
  if (!framesOK(input?.frames)) return { error: 'bad_input' };
  const previous = readTable(input.table);
  if (!previous) return { error: 'bad_table' };
  const keys = Object.fromEntries(previous.entries.map(entry => [entry.key, entry.ref]));
  const byIdentity = new Map(previous.entries.map(entry => [entry.identity, entry.key]));
  const seen = new Set();
  let next = previous.next;
  let error;
  const visit = (node, prefix) => {
    const result = copyNode(node, []);
    delete result.ref; // Only this supplied table can confer a public ref.
    if (keyed(node)) {
      const identity = JSON.stringify([prefix, node.key]);
      const key = JSON.stringify([prefix, node.key, node.role, textName(node)]);
      if (seen.has(identity)) error = 'duplicate_key';
      seen.add(identity);
      if (!own(keys, key)) {
        const old = byIdentity.get(identity);
        if (old) delete keys[old];
        if (next >= Number.MAX_SAFE_INTEGER) error = 'ref_exhausted';
        else keys[key] = `${prefix}e${next++}`;
      }
      result.ref = keys[key];
    }
    if (node.children?.length) result.children = node.children.map(child => visit(child, prefix));
    return result;
  };
  const frames = input.frames.map(frame => ({ prefix: frame.prefix, name: frame.name, tree: visit(frame.tree, frame.prefix) }));
  return error ? { error } : { frames, table: { keys, next } };
}

function displayedStates(node) {
  return [...new Set((node.states ?? []).map(clean).filter(Boolean))];
}

function validRef(ref) {
  return object(ref) && refOK(ref.ref) && tokenOK(ref.role) && typeof ref.name === 'string'
    && Array.isArray(ref.states) && ref.states.every(state => typeof state === 'string')
    && ['href', 'value'].every(key => !own(ref, key) || typeof ref[key] === 'string')
    && (!own(ref, 'frame') || (prefixOK(ref.frame) && ref.frame !== ''))
    && ref.ref.startsWith(`${ref.frame ?? ''}e`);
}

export function render(input) {
  if (!framesOK(input?.frames)) return { error: 'bad_input' };
  const lines = [];
  const refs = [];
  const seen = new Set();
  let badRef = false;
  const visit = (node, prefix, depth, inTable = false) => {
    const tableScope = inTable || node.role === 'table';
    if (node.role === 'fragment' && !keyed(node)) {
      for (const child of node.children ?? []) visit(child, prefix, depth, tableScope);
      return;
    }
    const name = clean(textName(node));
    const states = displayedStates(node);
    if (node.ref) {
      if (seen.has(node.ref) || !node.ref.startsWith(`${prefix}e`)) badRef = true;
      seen.add(node.ref);
    }
    const level = states.find(state => /^level=[1-9]\d*$/u.test(state));
    const role = node.role === 'heading' && level ? `h${level.slice(6)}` : node.role;
    // A plain text run is its quoted words alone: the role label `text` carries nothing the quotes do not.
    const bare = node.role === 'text' && name && !node.ref && !states.length && !own(node, 'url') && !own(node, 'value');
    // Complete text scans retain table ancestry for record consumers. Compact
    // rendering elsewhere keeps its existing two-level presentation.
    const shownDepth = input.preserveTableDepth === true && tableScope ? depth : Math.min(2, depth);
    let line = '  '.repeat(shownDepth) + (node.ref ? `${node.ref} ` : '') + (bare ? '' : role);
    if (name) line += bare ? JSON.stringify(name) : ` ${JSON.stringify(name)}`;
    const inline = node.role === 'generic' && keyed(node) && !name ? space(inlineText(node)) : '';
    if (inline) line += ` : ${JSON.stringify(clean(inline))}`;
    for (const state of states) if (!(node.role === 'heading' && state === level)) line += ` [${state}]`;
    if (own(node, 'url')) line += ` → ${clean(node.url)}`;
    if (own(node, 'value')) line += ` = ${JSON.stringify(clean(node.value))}`;
    lines.push(line);
    if (node.ref) refs.push({ ref: node.ref, role: node.role, name, states,
      ...(own(node, 'url') ? { href: clean(node.url) } : {}),
      ...(own(node, 'value') ? { value: clean(node.value) } : {}),
      ...(prefix ? { frame: prefix } : {}) });
    const childDepth = depth + (INDENT.has(node.role) ? 1 : 0);
    for (const child of node.children ?? []) if (!(inline && plainText(child))) visit(child, prefix, childDepth, tableScope);
  };
  for (const frame of input.frames) visit(frame.tree, frame.prefix, 0);
  return badRef ? { error: 'bad_input' } : { lines, refs };
}

// A cap never emits a partial line. Its character count includes the newline between retained lines (Unicode scalars).
export function cap(input) {
  if (!object(input) || !Array.isArray(input.lines) || !input.lines.every(line => typeof line === 'string')
    || !Array.isArray(input.refs) || !input.refs.every(validRef)
    || new Set(input.refs.map(ref => ref.ref)).size !== input.refs.length) return { error: 'bad_input' };
  const options = optionsOf(input.options);
  if (options.error) return options;
  const lines = [];
  let chars = 0;
  for (const line of input.lines.slice(options.offset, options.offset + options.limit)) {
    const cost = Array.from(line).length + (lines.length ? 1 : 0);
    if (chars + cost > options.maxChars) break;
    lines.push(line);
    chars += cost;
  }
  const refsOf = retainedLines => {
    const shown = new Set(retainedLines.map(line => /^\s*((?:f[1-9]\d*)?e[1-9]\d*) /u.exec(line)?.[1]).filter(Boolean));
    return input.refs.filter(ref => shown.has(ref.ref)).map(ref => ({ ...ref, ...(ref.states ? { states: [...ref.states] } : {}) }));
  };
  const refs = refsOf(lines);
  const truncated = lines.length < input.lines.length;
  // Continuation consumers can recheck every earlier line and its exact ref
  // metadata against this same rendered snapshot, including ownership outside
  // the overlapping slice. Ordinary scans keep their existing reply shape.
  const retainedLines = options.retain ? input.lines.slice(0, options.offset) : null;
  return { lines, refs, count: lines.length, ...(truncated ? { truncated: true, of: input.lines.length } : {}), offset: options.offset,
    ...(retainedLines ? { retained: { lines: retainedLines, refs: refsOf(retainedLines) } } : {}) };
}

function ariaNodeOK(node) {
  if (!object(node) || !tokenOK(node.role)) return false;
  if (!['name', 'ref', 'url', 'placeholder', 'text'].every(key => !own(node, key) || typeof node[key] === 'string')) return false;
  if (own(node, 'ref') && !refOK(node.ref)) return false;
  if (!['disabled', 'expanded', 'active', 'selected', 'ariaHidden'].every(key => !own(node, key) || node[key] === true)) return false;
  if (!['checked', 'pressed'].every(key => !own(node, key) || node[key] === true || node[key] === 'mixed')) return false;
  if (own(node, 'invalid') && ![true, 'grammar', 'spelling'].includes(node.invalid)) return false;
  if (own(node, 'level') && (!Number.isSafeInteger(node.level) || node.level < 1)) return false;
  if (own(node, 'cursor') && node.cursor !== 'pointer') return false;
  if (!validNode({ role: node.role, ...(own(node, 'box') ? { box: node.box } : {}) })) return false;
  return (!own(node, 'children') || (Array.isArray(node.children)
    && node.children.every(child => typeof child === 'string' || ariaNodeOK(child))))
    && !(own(node, 'text') && own(node, 'children'));
}

export function fromAriaTreeJson(json, options = {}) {
  if (!object(options)) return { error: 'bad_aria_json' };
  const { prefix = '' } = options;
  if (!prefixOK(prefix) || !Array.isArray(json) || !json.every(ariaNodeOK)) return { error: 'bad_aria_json' };
  const visit = node => {
    if (typeof node === 'string') return { role: 'text', name: node };
    const result = { role: node.role };
    if (own(node, 'name')) result.name = node.name;
    if (node.ref) result.key = node.ref.startsWith('e') ? prefix + node.ref : node.ref;
    const states = [];
    for (const key of ['checked', 'disabled', 'expanded', 'active', 'invalid', 'level', 'pressed', 'selected']) {
      if (own(node, key)) states.push(node[key] === true ? key : `${key}=${node[key]}`);
    }
    if (node.ariaHidden) states.push('aria-hidden');
    if (node.cursor) states.push('cursor=pointer');
    if (states.length) result.states = states;
    if (own(node, 'url')) result.url = node.url;
    if (node.box) result.box = { ...node.box };
    if (own(node, 'text')) {
      if (node.role === 'text') result.name = node.text;
      else result.children = [{ role: 'text', name: node.text }];
    } else if (node.children?.length) result.children = node.children.map(visit);
    return result;
  };
  return { role: 'fragment', children: json.map(visit) };
}

// A missed word lookup carries no scan offer (SCANHINT-OFF, 17 Oct 2026): measured on GLM-flash, the
// offer was taken once in fourteen misses and cost up to thirteen repeated looks; scan stays reachable
// through help. The function keeps its shape for its callers and returns the reply as it is.
export function scanMissHint({ reply } = {}) {
  return reply;
}

// Driver inventory becomes a bounded read plan before any document is read.
// Visibility remains a producer fact: a hidden frame is excluded after its
// holder is inspected, and a silent/unknown frame contributes to unread.
export function scanFramePlan({ frames } = {}) {
  if (!Array.isArray(frames) || frames.some(frame => !object(frame) || typeof frame.url !== 'string'
    || typeof frame.detached !== 'boolean')) return { error: 'bad_input' };
  const eligible = frames.map((frame, index) => ({ ...frame, index })).filter(frame => !frame.detached);
  const ordered = [...eligible.filter(frame => /^https?:/iu.test(frame.url) || frame.url === 'about:srcdoc'),
    ...eligible.filter(frame => frame.url === '')].map(frame => frame.index);
  return { indices: ordered.slice(0, 16), framesUnread: Math.max(0, ordered.length - 16) };
}

export function scanFrameSelection({ frames, frame } = {}) {
  if (!Array.isArray(frames)) return { error: 'bad_input' };
  if (frame === undefined) return { indices: frames.map((_, index) => index) };
  if (!(typeof frame === 'string' && frame.trim()) && !(Number.isSafeInteger(frame) && frame >= 0 && frame < 16)) return { error: 'bad_frame' };
  const indices = frames.flatMap((doc, index) => (typeof frame === 'number' ? index === frame
    : [doc.prefix, doc.name, doc.frameName, doc.url].includes(frame)) ? [index] : []);
  return indices.length === 1 ? { indices } : { error: 'frame_unavailable' };
}

export function structuralView(input) {
  // The op envelope follows the other pure modules; an omitted op composes the view.
  if (own(input ?? {}, 'op')) {
    switch (input.op) {
      case 'prune': return prune(input);
      case 'filter': return filter(input);
      case 'assign': return assign(input);
      case 'render': return render(input);
      case 'cap': return cap(input);
      case 'fromAriaTreeJson': return fromAriaTreeJson(input.json, input.options);
      case 'scanMissHint': return scanMissHint(input);
      case 'scanFramePlan': return scanFramePlan(input);
      case 'scanFrameSelection': return scanFrameSelection(input);
      default: return { error: 'unknown_op' };
    }
  }
  if (!framesOK(input?.frames)) return { error: 'bad_input' };
  const options = optionsOf(input.options);
  if (options.error) return options;
  const pruned = input.frames.map(frame => ({ ...frame, tree: prune({ tree: frame.tree }).tree }));
  const assigned = assign({ frames: pruned, table: input.table });
  if (assigned.error) return assigned;
  const frames = assigned.frames.map(frame => ({ ...frame, tree: filter({ tree: frame.tree, options }).tree }));
  return { ...cap({ ...render({ frames, preserveTableDepth: options.interactive === false && options.text === true }), options }),
    frames: input.frames.map(({ prefix, name }) => ({ prefix, name })), table: assigned.table };
}
