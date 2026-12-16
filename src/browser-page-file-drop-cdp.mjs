import { EventEmitter } from 'node:events';

const geometryError = () => Object.assign(new Error('Drop frame geometry could not be verified'), { reason: 'drop_geometry_unverified' });
const identity = [1, 0, 0, 1, 0, 0];
const pointThrough = (m, p) => ({ x: m[0] * p.x + m[2] * p.y + m[4], y: m[1] * p.x + m[3] * p.y + m[5] });
const compose = (a, b) => [a[0] * b[0] + a[2] * b[1], a[1] * b[0] + a[3] * b[1],
  a[0] * b[2] + a[2] * b[3], a[1] * b[2] + a[3] * b[3],
  a[0] * b[4] + a[2] * b[5] + a[4], a[1] * b[4] + a[3] * b[5] + a[5]];
const closePoint = (a, b) => Number.isFinite(a.x) && Number.isFinite(a.y)
  && Number.isFinite(b.x) && Number.isFinite(b.y) && Math.hypot(a.x - b.x, a.y - b.y) <= 1;
function inversePoint(m, p) {
  const det = m[0] * m[3] - m[1] * m[2];
  if (!Number.isFinite(det) || Math.abs(det) < 1e-12) throw geometryError();
  const x = p.x - m[4], y = p.y - m[5];
  return { x: (m[3] * x - m[2] * y) / det, y: (m[0] * y - m[1] * x) / det };
}
function contentTransform(q, { width, height }) {
  if (!Array.isArray(q) || q.length !== 8 || !q.every(Number.isFinite)
    || !Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0
    || !closePoint({ x: q[4], y: q[5] }, { x: q[2] + q[6] - q[0], y: q[3] + q[7] - q[1] })) throw geometryError();
  const m = [(q[2] - q[0]) / width, (q[3] - q[1]) / width,
    (q[6] - q[0]) / height, (q[7] - q[1]) / height, q[0], q[1]];
  // Also refuse almost-collinear axes: an unstable inverse cannot certify a hit.
  const area = Math.abs(m[0] * m[3] - m[1] * m[2]);
  if (area <= 1e-12 || area <= 1e-8 * Math.hypot(m[0], m[1]) * Math.hypot(m[2], m[3])) throw geometryError();
  return m;
}

// This small facade deliberately has no driver dependency. Every function is
// evaluated in a reusable named isolated world with operation-owned object
// groups; a raw driver Frame or ElementHandle can never implicitly select MAIN.
export async function createDropPage(session, run, group) {
  let closed = false;
  let nextMessageId = 0;
  const frames = [];
  const framesById = new Map();
  const sessions = new Set([session]);
  const nested = new Set();
  const handles = new Set();
  // Reuse the named world across operations: Chrome has no explicit API to
  // destroy one. The object group, handles and probe state remain per operation.
  const worldName = 'apc-file-drop';
  const quietly = promise => { Promise.resolve(promise).catch(() => {}); };
  const send = (port, method, params = {}) => run(port.send(method, params));
  const ensureOpen = () => { if (closed) throw new Error('Drop CDP facade is closed'); };

  // Attach only an already-known descendant frame. Non-flat CDP sessions let
  // us route OOPIF messages through the owned page's public CDPSession without
  // browser-level target discovery, auto-attach or driver-internal APIs.
  async function attachFrame(frameId) {
    const pending = session.send('Target.attachToTarget', { targetId: frameId, flatten: false });
    pending.then(result => {
      if (closed) quietly(session.send('Target.detachFromTarget', { sessionId: result.sessionId }));
    }, () => {});
    const { sessionId } = await run(pending);
    ensureOpen();
    const port = new EventEmitter();
    const awaiting = new Map();
    let detached = false;
    const onMessage = event => {
      if (event.sessionId !== sessionId) return;
      let message;
      try { message = JSON.parse(event.message); } catch { return; }
      if (message.id !== undefined) {
        const waiter = awaiting.get(message.id);
        if (!waiter) return;
        awaiting.delete(message.id);
        if (message.error) waiter.reject(new Error(message.error.message ?? 'Nested CDP command failed'));
        else waiter.resolve(message.result ?? {});
      } else if (message.method) port.emit(message.method, message.params ?? {});
    };
    const onDetached = event => { if (event.sessionId === sessionId) port.close(false); };
    session.on('Target.receivedMessageFromTarget', onMessage);
    session.on('Target.detachedFromTarget', onDetached);
    port.send = (method, params = {}) => {
      if (detached || closed) return Promise.reject(new Error('Drop child CDP session is closed'));
      const id = ++nextMessageId;
      const response = new Promise((resolve, reject) => awaiting.set(id, { resolve, reject }));
      Promise.resolve(session.send('Target.sendMessageToTarget', {
        sessionId, message: JSON.stringify({ id, method, params }),
      })).catch(error => {
        const waiter = awaiting.get(id);
        awaiting.delete(id);
        waiter?.reject(error);
      });
      return response;
    };
    port.close = (detach = true) => {
      if (detached) return;
      detached = true;
      session.off('Target.receivedMessageFromTarget', onMessage);
      session.off('Target.detachedFromTarget', onDetached);
      for (const waiter of awaiting.values()) waiter.reject(new Error('Drop child CDP session is closed'));
      awaiting.clear();
      port.removeAllListeners();
      if (detach) quietly(session.send('Target.detachFromTarget', { sessionId }));
    };
    sessions.add(port);
    nested.add(port);
    return port;
  }

  function argument(value, frame) {
    if (value instanceof DropHandle) {
      if (value.disposed || value.frame !== frame) throw new Error('Drop handles must remain in their isolated frame');
      return value.objectId ? { objectId: value.objectId } : { value: value.value };
    }
    return value === undefined ? {} : { value };
  }

  async function evaluate(frame, fn, args, returnByValue) {
    ensureOpen();
    if (typeof fn !== 'function') throw new TypeError('Drop evaluation requires a function');
    const pending = frame.session.send('Runtime.callFunctionOn', {
      functionDeclaration: `function(...args) { return (${fn.toString()})(...args); }`,
      executionContextId: frame.contextId,
      arguments: args.map(value => argument(value, frame)),
      objectGroup: group,
      returnByValue,
      awaitPromise: true,
      silent: true,
    });
    pending.then(result => {
      if (closed && result.result?.objectId) quietly(frame.session.send('Runtime.releaseObject', { objectId: result.result.objectId }));
    }, () => {});
    const response = await run(pending);
    ensureOpen();
    if (response.exceptionDetails) throw new Error(response.exceptionDetails.exception?.description
      ?? response.exceptionDetails.text ?? 'Drop isolated evaluation failed');
    const result = response.result ?? {};
    return returnByValue ? result.value : new DropHandle(frame, result);
  }

  class DropHandle {
    constructor(frame, remote) {
      this.frame = frame;
      this.session = frame.session;
      this.objectId = remote.objectId;
      this.value = remote.value;
      this.subtype = remote.subtype;
      this.disposed = false;
      handles.add(this);
    }
    evaluate(fn, arg) { return evaluate(this.frame, fn, [this, arg], true); }
    evaluateHandle(fn, arg) { return evaluate(this.frame, fn, [this, arg], false); }
    asElement() { return this.objectId && this.subtype === 'node' ? this : null; }
    async dispose() {
      if (this.disposed) return;
      this.disposed = true;
      handles.delete(this);
      if (this.objectId) quietly(this.session.send('Runtime.releaseObject', { objectId: this.objectId }));
    }
    async scrollIntoViewIfNeeded() {
      ensureOpen();
      await send(this.session, 'DOM.scrollIntoViewIfNeeded', { objectId: this.objectId });
    }
    boundingBox() { return this.box('border'); }
    async withGeometry(use) {
      const maps = new Map([[frames[0], identity]]);
      const owners = [];
      try {
        const chain = [];
        for (let frame = this.frame; frame.parentFrame(); frame = frame.parentFrame()) chain.unshift(frame);
        for (const frame of chain) {
          const owner = await frame.frameElement();
          const row = { frame, owner };
          owners.push(row);
          row.size = await evaluate(frame, () => ({ width: innerWidth, height: innerHeight }), [], true);
          row.quad = (await send(owner.session, 'DOM.getBoxModel', { objectId: owner.objectId })).model?.content;
          // Native boxes already include SAME-PROCESS ancestry, in that
          // renderer's root viewport. Compose at renderer boundaries only.
          maps.set(frame, compose(maps.get(frame.parent.sessionRoot), contentTransform(row.quad, row.size)));
        }
        return await use(maps, owners);
      } catch (error) {
        if (error.reason === 'deadline' || error.reason === 'aborted') throw error;
        throw geometryError();
      } finally { for (const { owner } of owners) await owner.dispose(); }
    }
    async dropPoint() {
      return this.withGeometry(async (maps, owners) => {
        const local = await this.evaluate(node => {
          const r = node.getBoundingClientRect();
          return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
        });
        const point = pointThrough(maps.get(this.frame), local);
        // Check the independent native box against the local DOM geometry.
        const q = (await send(this.session, 'DOM.getBoxModel', { objectId: this.objectId })).model?.border;
        if (!Array.isArray(q) || q.length !== 8 || !q.every(Number.isFinite)
          || !closePoint(point, pointThrough(maps.get(this.frame.sessionRoot),
            { x: (q[0] + q[2] + q[4] + q[6]) / 4, y: (q[1] + q[3] + q[5] + q[7]) / 4 }))) throw geometryError();
        const hits = (node, p) => {
          const top = node.getRootNode().elementFromPoint?.(p.x, p.y) ?? document.elementFromPoint(p.x, p.y);
          return node.isConnected && p.x >= 0 && p.y >= 0 && p.x < innerWidth && p.y < innerHeight
            && (top === node || node.contains(top));
        };
        for (const { frame, owner, quad, size } of owners) {
          const parentPoint = inversePoint(maps.get(frame.parent), point);
          if (!closePoint(pointThrough(maps.get(frame.parent), parentPoint), point)
            || !await owner.evaluate(hits, parentPoint)) throw geometryError();
          // A layout change while gathering/hit-testing the chain invalidates
          // the snapshot. Never combine a new quad with an old inverse.
          const current = (await send(owner.session, 'DOM.getBoxModel', { objectId: owner.objectId })).model?.content;
          contentTransform(current, size);
          if ([0, 2, 4, 6].some(i => !closePoint({ x: current[i], y: current[i + 1] },
            { x: quad[i], y: quad[i + 1] }))) throw geometryError();
          const now = await evaluate(frame, () => ({ width: innerWidth, height: innerHeight }), [], true);
          if (now.width !== size.width || now.height !== size.height) throw geometryError();
        }
        const back = inversePoint(maps.get(this.frame), point);
        if (!closePoint(back, local) || !await this.evaluate(hits, back)) throw geometryError();
        return point;
      });
    }
    async box(kind) {
      ensureOpen();
      const { model } = await send(this.session, 'DOM.getBoxModel', { objectId: this.objectId });
      const quad = model?.[kind];
      if (!quad?.length) return null;
      const bounds = matrix => {
        const points = [0, 2, 4, 6].map(i => pointThrough(matrix, { x: quad[i], y: quad[i + 1] }));
        const x = Math.min(...points.map(p => p.x)), y = Math.min(...points.map(p => p.y));
        return { x, y, width: Math.max(...points.map(p => p.x)) - x, height: Math.max(...points.map(p => p.y)) - y };
      };
      return this.frame.sessionRoot.parentFrame()
        ? this.withGeometry(maps => bounds(maps.get(this.frame.sessionRoot))) : bounds(identity);
    }
  }

  class DropFrame {
    constructor(id, parent, port, sessionRoot) {
      this.id = id;
      this.parent = parent;
      this.session = port;
      this.sessionRoot = sessionRoot ?? this;
      this.contextId = undefined;
    }
    parentFrame() { return this.parent; }
    evaluateHandle(fn, arg) { return evaluate(this, fn, [arg], false); }
    async frameElement() {
      ensureOpen();
      if (!this.parent) throw new Error('Main drop frame has no owner element');
      const { backendNodeId } = await send(this.parent.session, 'DOM.getFrameOwner', { frameId: this.id });
      const pending = this.parent.session.send('DOM.resolveNode', {
        backendNodeId, objectGroup: group, executionContextId: this.parent.contextId,
      });
      pending.then(result => {
        if (closed && result.object?.objectId) quietly(this.parent.session.send('Runtime.releaseObject', { objectId: result.object.objectId }));
      }, () => {});
      const { object } = await run(pending);
      ensureOpen();
      if (!object?.objectId) throw new Error('Drop frame owner is unavailable');
      return new DropHandle(this.parent, object);
    }
  }

  async function addTree(tree, parent, port, sessionRoot) {
    if (!tree?.frame?.id) throw new Error('Drop page frame tree is unavailable');
    const id = tree.frame.id;
    let frame = framesById.get(id);
    if (frame) return frame;
    frame = new DropFrame(id, parent, port, sessionRoot);
    framesById.set(id, frame);
    frames.push(frame);
    let childTree = tree;
    try {
      const created = await send(port, 'Page.createIsolatedWorld', { frameId: id, worldName });
      frame.contextId = created.executionContextId;
    } catch (error) {
      ensureOpen();
      if (!parent || frame.sessionRoot === frame || error.reason === 'deadline' || error.reason === 'aborted') throw error;
      // OOPIFs have their own CDP execution contexts. An ordinary detached
      // frame cannot be attached and therefore fails closed here as well.
      frame.session = await attachFrame(id);
      frame.sessionRoot = frame;
      const created = await send(frame.session, 'Page.createIsolatedWorld', { frameId: id, worldName });
      frame.contextId = created.executionContextId;
      childTree = (await send(frame.session, 'Page.getFrameTree')).frameTree;
      if (childTree?.frame?.id !== id) throw new Error('Drop child session does not own the requested frame');
    }
    if (!Number.isInteger(frame.contextId)) throw new Error('Drop isolated context is unavailable');
    for (const child of childTree.childFrames ?? []) await addTree(child, frame, frame.session, frame.sessionRoot);
    return frame;
  }

  async function discoverFrameOwners(root) {
    // Page.getFrameTree is renderer-local: a remote iframe can be absent
    // altogether, so a failed createIsolatedWorld is not enough to discover
    // OOPIFs. The native DOM still identifies each iframe owner's frameId.
    // Stay inside this owned document (including local frames/shadow roots),
    // never enumerate browser-wide targets or infer identity from a URL.
    const { root: document } = await send(root.session, 'DOM.getDocument', { depth: -1, pierce: true });
    const owners = [];
    const visit = (node, parentId) => {
      if (!node) return;
      const frameId = node.nodeType === 1 ? node.frameId : undefined;
      if (frameId) owners.push({ id: frameId, parentId, local: Boolean(node.contentDocument) });
      for (const child of node.children ?? []) visit(child, parentId);
      for (const shadow of node.shadowRoots ?? []) visit(shadow, parentId);
      if (node.contentDocument) visit(node.contentDocument, frameId ?? parentId);
    };
    visit(document, root.id);
    for (const { id, parentId, local } of owners) {
      if (framesById.has(id)) continue;
      const parent = framesById.get(parentId);
      if (!parent || parent.session !== root.session) throw new Error('Drop frame owner is unavailable');
      if (local) {
        // Blank/srcdoc and same-process documents keep the parent's route.
        await addTree({ frame: { id } }, parent, root.session, root);
      } else {
        const port = await attachFrame(id);
        const { frameTree } = await send(port, 'Page.getFrameTree');
        if (frameTree?.frame?.id !== id) throw new Error('Drop child session does not own the requested frame');
        await addTree(frameTree, parent, port, null);
      }
    }
  }

  function close() {
    if (closed) return;
    // Start group release before making nested send() reject new calls. These
    // are best-effort cleanup, never an unbounded extension of the operation.
    for (const port of sessions) quietly(port.send('Runtime.releaseObjectGroup', { objectGroup: group }));
    closed = true;
    for (const handle of handles) { handle.disposed = true; }
    handles.clear();
    for (const port of nested) port.close();
  }

  try {
    const { frameTree } = await send(session, 'Page.getFrameTree');
    await addTree(frameTree, null, session, null);
    // Set iteration also visits sessions added by discovery. Each remote
    // renderer supplies its own local tree/DOM, including nested OOPIF owners.
    for (const port of sessions) {
      const root = frames.find(frame => frame.session === port && frame.sessionRoot === frame);
      if (root) await discoverFrameOwners(root);
    }
    return { frames: () => [...frames], mainFrame: () => frames[0], sessions: () => [...sessions], close };
  } catch (error) { close(); throw error; }
}
