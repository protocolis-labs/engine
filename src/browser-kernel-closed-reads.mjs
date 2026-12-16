// EDGEFRAMES (2 Dec 2026): reads of a document that no look in APC's world reaches, by the browser's own protocol on the
// document's node (DOM.describeNode, pierce) and resolved into APC's isolated world: never code in the page's world. Kept
// apart from browser-kernel-isolated-dom.mjs (whose lines earlier layers registered); only its public surface is used.
//
// closedRootControlsOf (F5, EF11): how many closed shadow roots of a frame's own document hold controls (an input, a
// select, a textarea, a button, an editable): a look says so instead of waiting for words that never come. A frame inside
// is that frame's to read. null when it could not be read in time.
//
// coverCopiesByProtocolOf (F2, ATTACK-EDGE-FRAMES-BUILD rulings 6b/6c and the re-attack's R2-1): what a picture must cover
// that no look in APC's world reaches: copies of a value the broker filled inside closed shadow roots (text, a box's value,
// an attribute; a box the broker filled there), and the ::before/::after/::marker boxes of any element whose attribute holds
// a value (a `content: attr()` drawn outside the element's own box). Geometry: the element's own rects in APC's world; a
// pseudo-element's by its box model relative to its element's. `says(text)`: the caller's matcher. Answers [{kind, rects}]
// in the document's CSS px, or null when it could not be read whole in time (any bound reached: never a silent stop).

const describeDocument = async (dom, frame, untilMs) => {
  const wrapped = dom.frame(frame);
  if (!wrapped) return null;
  const handle = await wrapped.evaluateHandle(() => document);
  try { return { wrapped, handle, described: await dom.domCommand(handle, 'DOM.describeNode', { depth: -1, pierce: true }, untilMs) }; }
  catch (error) { handle.dispose?.().catch?.(() => {}); throw error; }
};

export async function closedRootControlsOf(dom, frame, untilMs) {
  let read;
  try { read = await describeDocument(dom, frame, untilMs); } catch { return null; }
  if (!read) return null;
  read.handle.dispose?.().catch?.(() => {});
  const control = node => ['INPUT', 'SELECT', 'TEXTAREA', 'BUTTON'].includes(node.nodeName)
    || (Array.isArray(node.attributes) && node.attributes.some((value, index) => index % 2 === 0 && value === 'contenteditable'));
  let count = 0, visited = 0;
  const holds = (node, depth) => {
    if (!node || typeof node !== 'object' || depth > 400 || ++visited > 200_000) return false;
    if (control(node)) return true;
    for (const shadow of node.shadowRoots ?? []) if (holds(shadow, depth + 1)) return true;
    if (node.nodeName === 'IFRAME' || node.nodeName === 'FRAME') return false;
    for (const child of node.children ?? []) if (holds(child, depth + 1)) return true;
    return false;
  };
  const walk = (node, depth) => {
    if (!node || typeof node !== 'object' || depth > 400 || ++visited > 200_000 || count >= 64) return;
    for (const shadow of node.shadowRoots ?? []) {
      if (shadow.shadowRootType === 'closed' && holds(shadow, depth + 1)) count += 1;
      else walk(shadow, depth + 1);
    }
    if (node.nodeName === 'IFRAME' || node.nodeName === 'FRAME') return;
    for (const child of node.children ?? []) walk(child, depth + 1);
  };
  walk(read.described?.node, 0);
  return count;
}

const prefixOf = objectId => {
  const parts = `${objectId ?? ''}`.split('.');
  return parts.length === 3 ? `${parts[0]}.${parts[1]}` : null;
};
const bounded = (work, untilMs) => {
  let timer;
  const late = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('late')), Math.max(1, untilMs - Date.now())); timer.unref?.(); });
  return Promise.race([Promise.resolve().then(work), late]).finally(() => clearTimeout(timer));
};

export async function coverCopiesByProtocolOf(dom, frame, says, untilMs) {
  if (typeof says !== 'function') return null;
  let read;
  try { read = await describeDocument(dom, frame, untilMs); } catch { return null; }
  if (!read) return null;
  const { wrapped, handle, described } = read;
  const world = handle.world;
  try {
    // (Re-attack R2-1: a bound reached is said, never a silent stop: the answer is then null, the read incomplete.)
    const LIMIT = 2048, PSEUDO_LIMIT = 256;
    const nodes = [], pseudos = [];
    let visited = 0, incomplete = false;
    const textOf = (node, depth = 0, budget = { left: 2048 }) => {
      if (!node || depth > 32 || budget.left <= 0) return '';
      if (node.nodeType === 3) { const text = `${node.nodeValue ?? ''}`.slice(0, budget.left); budget.left -= text.length; return text; }
      return (node.children ?? []).map(child => textOf(child, depth + 1, budget)).join('');
    };
    // (Returns whether anything inside this node was taken: a matched element's ancestors are not taken again for its text.)
    const walk = (node, depth, closed) => {
      if (!node || typeof node !== 'object') return false;
      if (depth > 400 || ++visited > 300_000) { incomplete = true; return false; }
      let taken = false;
      for (const shadow of node.shadowRoots ?? []) taken = walk(shadow, depth + 1, closed || shadow.shadowRootType === 'closed') || taken;
      // Another document (a frame's) is that frame's to read.
      if (node.nodeName !== 'IFRAME' && node.nodeName !== 'FRAME') for (const child of node.children ?? []) taken = walk(child, depth + 1, closed) || taken;
      if (node.nodeType === 1) {
        const attributes = Array.isArray(node.attributes) ? node.attributes : [];
        let attributeHit = false;
        for (let index = 1; index < attributes.length && !attributeHit; index += 2) attributeHit = says(`${attributes[index] ?? ''}`);
        if (attributeHit && Array.isArray(node.pseudoElements)) {
          for (const pseudo of node.pseudoElements) {
            if (!['before', 'after', 'marker'].includes(pseudo?.pseudoType) || !Number.isSafeInteger(pseudo.backendNodeId)) continue;
            if (pseudos.length >= PSEUDO_LIMIT) { incomplete = true; break; }
            pseudos.push({ pseudo: pseudo.backendNodeId, owner: node.backendNodeId });
          }
        }
        if (closed && nodes.length >= LIMIT) incomplete = true;
        else if (closed && Number.isSafeInteger(node.backendNodeId)) {
          const name = `${node.nodeName ?? ''}`.toUpperCase();
          if (['INPUT', 'TEXTAREA', 'SELECT'].includes(name)) nodes.push({ id: node.backendNodeId, box: true }); // (its value is read in APC's world)
          else if (attributeHit) { nodes.push({ id: node.backendNodeId, kind: 'attribute' }); taken = true; }
          else if (!taken && (node.children ?? []).length > 0 && (node.children ?? []).length <= 32 && says(textOf(node))) { nodes.push({ id: node.backendNodeId, kind: 'text' }); taken = true; }
        }
      }
      return taken;
    };
    if (!described?.node) return null;
    walk(described.node, 0, false);
    if (incomplete) return null;
    const items = [];
    const resolveCall = async (backendNodeId, declaration) => {
      let objectId = null;
      try {
        const resolved = await bounded(() => dom.domCommand(handle, 'DOM.resolveNode', { executionContextId: world.contextId }, untilMs, { backendNodeId }), untilMs);
        objectId = resolved?.object?.objectId ?? null;
        if (typeof objectId !== 'string' || prefixOf(objectId) !== world.prefix) return null;
        return await dom.call(wrapped, declaration, null, { untilMs, bound: world, objectId });
      } catch { return null; }
      finally { if (typeof objectId === 'string') Promise.resolve().then(() => world.session.send('Runtime.releaseObject', { objectId })).catch(() => {}); }
    };
    const RECTS = `function () {
      const rects = target => [...target.getClientRects()].filter(box => box.width > 0 && box.height > 0).map(box => [box.x, box.y, box.width, box.height]);
      const tag = this.localName;
      const boxed = tag === 'input' || tag === 'textarea' || tag === 'select';
      const filled = globalThis[Symbol.for('apc.edgeframes.brokerFilled')];
      const value = boxed ? String(this.value ?? '') : '';
      let own = rects(this);
      if (!boxed || tag === 'textarea') { const range = document.createRange(); range.selectNodeContents(this); own = own.concat(rects(range)); }
      return { rects: own, value: boxed ? value : null, filled: boxed && value !== '' && filled instanceof WeakSet && filled.has(this) };
    }`;
    for (const node of nodes) {
      if (Date.now() >= untilMs) return null;
      const got = await resolveCall(node.id, RECTS);
      if (!got || !Array.isArray(got.rects) || !got.rects.length) continue;
      if (node.box) {
        if (got.filled === true) items.push({ kind: 'filled', rects: got.rects });
        else if (typeof got.value === 'string' && got.value !== '' && says(got.value)) items.push({ kind: 'value', rects: got.rects });
        continue;
      }
      items.push({ kind: node.kind, rects: got.rects });
    }
    const BOX = `function () { const box = this.getBoundingClientRect(); return [box.x, box.y, box.width, box.height]; }`;
    const boundsOf = quad => {
      if (!Array.isArray(quad) || quad.length < 8) return null;
      const xs = [quad[0], quad[2], quad[4], quad[6]], ys = [quad[1], quad[3], quad[5], quad[7]];
      const left = Math.min(...xs), top = Math.min(...ys);
      return [left, top, Math.max(...xs) - left, Math.max(...ys) - top];
    };
    const boxModel = async backendNodeId => {
      try { return boundsOf((await bounded(() => dom.domCommand(handle, 'DOM.getBoxModel', {}, untilMs, { backendNodeId }), untilMs))?.model?.border); }
      catch { return null; }
    };
    for (const { pseudo, owner } of pseudos) {
      if (Date.now() >= untilMs) return null;
      const pseudoBox = await boxModel(pseudo);
      if (!pseudoBox || !(pseudoBox[2] > 0 && pseudoBox[3] > 0)) continue;
      const ownerBox = await boxModel(owner);
      const ownerRect = await resolveCall(owner, BOX);
      // (A pseudo-element whose element could not be placed: said as not read, so the caller fails closed.)
      if (!ownerBox || !Array.isArray(ownerRect)) return null;
      // The pseudo-element where the document draws it: its offset from its element in the box model, from the element's
      // own rect in APC's world.
      items.push({ kind: 'pseudo', rects: [[ownerRect[0] + pseudoBox[0] - ownerBox[0], ownerRect[1] + pseudoBox[1] - ownerBox[1], pseudoBox[2], pseudoBox[3]]] });
    }
    return items;
  } finally { handle.dispose?.().catch?.(() => {}); }
}
