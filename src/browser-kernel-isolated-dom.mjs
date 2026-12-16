import { KEY_TARGET_CHECKED, keyTargetOnTarget, requireKeyTarget } from './browser-page-key-target.mjs';
// APC's own driver layer for the page: Playwright-shaped Page, Frame,
// Locator and element-handle objects whose every page function runs in
// APC's isolated world of the frame (Page.createIsolatedWorld, reached
// through the runtime's own CDP sessions), whose selectors resolve by
// Playwright's own engine run there (src/vendor/playwright-aria: the
// vendored selector parser and evaluator, and APC's kit), and whose input is
// the browser's trusted input sent by the driver's mouse and keyboard.
//
// Why: a driver's locator and element-handle calls run Playwright's
// InjectedScript, which dispatches `__playwright_mark_target__` (and, on
// patchright, `__playwright_reset_targets__`) on the element and document —
// events any page script receives — and an element handle adopted into the
// page's main world runs `InjectedScript.previewNode` there. playwright-core
// runs page.evaluate in the page's main world. None of that happens here:
//   - nothing runs in the page's main world, ever (no evaluate, no handle);
//   - no event is dispatched by APC except the untrusted input/change a
//     native select's or a value-set input's fill dispatches (Playwright's
//     own semantics, kept: that path is not this layer's to change);
//   - the page sees what a person's input makes it see: trusted pointer and
//     key events, focus, selection.
// With no isolated world for a frame (no CDP channel), every call fails
// closed; it never falls back to the driver.
//
// The objects follow the driver API APC's page modules use (the same names,
// arguments, answers, and the error phrases those modules read: "Timeout",
// "intercepts pointer events", "not visible", "not stable", "Element is not
// attached to the DOM", "locator resolved to", "Execution context was
// destroyed"). Semantics are ports of Playwright v1.63.0's server
// (packages/playwright-core/src/server/dom.ts, frames.ts, chromium/crPage.ts
// — Apache-2.0): retries, scroll alternation, clickable point, hit-target
// check, fill, selectOption, setChecked. What is not ported (hit-target event
// interceptors, waiting for navigations an input started, locator handlers)
// is named where it would be.
import { heldCall, isHeldDeclaration } from './browser-held-functions.mjs';
import { gridReaderWire } from './browser-grid-reader-transport.mjs';
import { isComposedPageFunction } from './page-function-text.mjs';
import { dispatchRecipeInput, IsolatedDomError, pasteFenced, recipeInputDevice, recipeInputView } from './apc-recipe-input.mjs';
import { parseEvaluationResultValue, serializeAsCallArgument } from './vendor/playwright-aria/serializers.generated.mjs';
import { ARIA_ENGINE_INSTALL, ARIA_ENGINE_VERSION } from './vendor/playwright-aria/aria-engine.generated.mjs';
import { ariaRegionInPage } from './browser-kernel-aria-region.mjs';
import { currentOp } from './apc-op-bounds.mjs';
import { markFired } from './apc-journal-fired.mjs';

// PAIR29 cut 2: the act record's delivery witness. Every input this layer
// dispatches to the page is counted on the op it runs in (the owner's op
// context, by symbol, on the root of an attempt's chain), at the input
// boundary: after the driver's own step returned, never before preflight
// (scroll, point, hit test, admission) could still refuse it.
const INPUT_DISPATCHED = Symbol.for('apc.inputDispatched');
const INPUT_COUNTED = Symbol.for('apc.inputCounted');
export function noteInputDispatched(op = currentOp()) {
  if (!op || typeof op !== 'object') return;
  let root = op;
  for (let above = Object.getPrototypeOf(root); above && above !== Object.prototype; above = Object.getPrototypeOf(root)) root = above;
  root[INPUT_DISPATCHED] = (Number.isInteger(root[INPUT_DISPATCHED]) ? root[INPUT_DISPATCHED] : 0) + 1;
}
// The driver's devices, as the layer hands them to every caller (its own handle
// methods and the surface actions' raw key and pointer paths alike), count what
// they dispatch. In process (the driver's connection exposes its server objects),
// the count sits on the server's own primitives, after each is acknowledged: the
// keyboard's key down and inserted text, the mouse's button down. The driver's
// composites (press, type, click) stay its own, with their error messages and
// instrumentation, and a keydown or mousedown the page received counts even
// when the up after it fails. Without that route, the client's composites count
// as they resolve. Patched in place once, objects keeping their identity (as
// the acted observer does).
const INPUT_SETTER = Symbol.for('apc.inputSetter');
export { INPUT_SETTER };
const patchCounted = (object, name, { skip = () => false } = {}) => {
  const method = object?.[name];
  if (typeof method !== 'function') return;
  object[name] = async function (...args) {
    // Ordinary native input has no replay dispatch wrapper. Sample the same
    // private owner hook here, after device admission and before input; the
    // owner's once-per-op guard also covers paths sampled by replay already.
    try { if (!skip(args)) currentOp()?.[Symbol.for('apc.freshnessBeforeInput')]?.(); }
    catch { /* unknown freshness cannot change or fail native input */ }
    const result = await method.apply(this, args); if (!skip(args)) noteInputDispatched(); return result;
  };
};
export function observeServerInput(page) {
  try {
    const connection = page?._connection;
    if (typeof connection?.toImpl !== 'function') return false;
    const impl = connection.toImpl(page);
    if (!impl || typeof impl !== 'object' || !impl.keyboard || !impl.mouse) return false;
    if (impl[INPUT_COUNTED] === true) return true;
    // Server signatures: keyboard.down(progress, key), keyboard.insertText(progress, text), mouse.down(progress, options).
    patchCounted(impl.keyboard, 'down');
    patchCounted(impl.keyboard, 'insertText', { skip: args => `${args[1] ?? ''}` === '' });
    patchCounted(impl.mouse, 'down');
    Object.defineProperty(impl, INPUT_COUNTED, { value: true, configurable: true });
    return true;
  } catch { return false; }
}
const COUNTED_METHODS = Object.freeze({ keyboard: ['down', 'insertText', 'press', 'type'], mouse: ['click', 'dblclick', 'down'] });
export function countInputDevice(device, kind) {
  if (!device || typeof device !== 'object' || device[INPUT_COUNTED] === true) return device;
  for (const name of COUNTED_METHODS[kind] ?? []) {
    patchCounted(device, name, { skip: args => (name === 'insertText' || name === 'type') && `${args[0] ?? ''}` === '' });
  }
  try { Object.defineProperty(device, INPUT_COUNTED, { value: true, configurable: true }); } catch { /* a sealed device is left as it is */ }
  return device;
}
// The devices for a driver page, counted one way or the other (the keyboard paste-fenced).
function countedDevice(page, kind) {
  const device = page?.[kind];
  const counted = observeServerInput(page) ? device : countInputDevice(device, kind);
  return kind === 'keyboard' ? pasteFenced(counted) : counted;
}
import { motionFactsInPage } from './browser-page-motion.mjs';
import { pressReach } from './pure/press-reach.mjs';
import { selectListRead, selectMirrorInPage } from './browser-page-select-list.mjs';

export const ISOLATED_DOM_SCHEMA = 'apc-isolated-dom.v1';
const DRIVER = Symbol('apc.isolatedDom.driver');
const VERSION = JSON.stringify(ARIA_ENGINE_VERSION);
const DEFAULT_TIMEOUT_MS = 1_000;
const CALL_CEILING_MS = 30_000;
const RETRY_WAITS = [0, 20, 100, 100, 500];
const LOCATOR_WAITS = [0, 20, 50, 100, 100, 500];
const SCROLL_OPTIONS = [undefined, { block: 'end', inline: 'end' }, { block: 'center', inline: 'center' }, { block: 'start', inline: 'start' }];
// A selector that names nothing now (a locator's evaluation waits for one).
const MISSING = Symbol('apc.isolatedDom.missing');

export { IsolatedDomError };

// Keep each trusted pointer phase separate: movement and down can run the
// application's handlers before native release activates a submit. Admission
// failures after any phase are terminal; an uncertain release is never replayed.
export async function admittedPointerClick(mouse, point, admit, send, options = {}) {
  let pressed = false;
  const button = options.button ?? 'left';
  const buttons = { left: 1, right: 2, middle: 4 }[button] ?? 1;
  const modifiers = (options.modifiers ?? []).reduce((mask, key) => mask | ({ Alt: 1, Control: 2, Meta: 4, Shift: 8 }[key] ?? 0), 0);
  const dispatch = params => dispatchRecipeInput(() => send({ ...params, modifiers }));
  try {
    await mouse.move(point.x, point.y);
    if (await admit() !== true) throw new Error('Admission changed after pointer movement');
    pressed = true;
    await dispatch({ type: 'mousePressed', ...point, button, buttons, clickCount: 1 });
    noteInputDispatched();
    if (Number.isFinite(options.delay) && options.delay > 0) await sleep(options.delay);
    if (await admit() !== true) throw new Error('Admission changed after pointer press');
    await dispatch({ type: 'mouseReleased', ...point, button, buttons: 0, clickCount: 1 });
    pressed = false;
  } catch (error) {
    throw new IsolatedDomError('isolated_dom_admission_refused', `Guarded pointer input stopped: ${String(error?.message ?? error)}`);
  } finally {
    // A release at the target still clicks even with clickCount zero. A native
    // no-buttons move outside the viewport first clears pending pointer capture;
    // release there cannot activate the held submit. The driver's mouse never
    // acquired a button, so its subsequent movement cannot start a drag probe.
    if (pressed) {
      try {
        const outside = { x: -20, y: -20 };
        // This is cleanup of already-started input, even when the op expired.
        // Do not release if capture reset was not acknowledged: a captured up
        // could activate the very target whose admission has just failed.
        await send({ type: 'mouseMoved', ...outside, button: 'none', buttons: 0, modifiers });
        await send({ type: 'mouseReleased', ...outside, button, buttons: 0, clickCount: 0, modifiers });
      } catch (error) {
        throw new IsolatedDomError('isolated_dom_admission_refused', `Pointer cancellation is uncertain: ${String(error?.message ?? error)}`);
      }
    }
  }
}

// Pure isolated read: a geometric hit alone does not establish where a captured
// Chromium mouse pointer (id 1) will release. A foreign capture is terminal.
export function pointerCaptureIsLocal(root, node = root, scan = null) {
  const roots = [...new Set([root.nodeType === 11 ? root : root.ownerDocument, node.getRootNode()])];
  let visited = 0;
  for (let at = 0; at < roots.length; at++) {
    for (const element of roots[at].querySelectorAll('*')) {
      if (++visited > 10000) {
        if (scan) scan.unfinished = true;
        return false;
      }
      if (element.hasPointerCapture?.(1) && element !== node && !node.contains(element)) return false;
      if (element.shadowRoot) roots.push(element.shadowRoot);
    }
  }
  return true;
}

// The admission path needs the reason for a refusal. Keep the public reader's
// boolean contract, and embed it so this diagnostic runs in the same isolated
// read without another scan or any page-global dependency.
const pointerCaptureLocality = new Function(`return function pointerCaptureLocality(root, node = root) {
  const scan = {};
  const local = (${pointerCaptureIsLocal.toString()})(root, node, scan);
  return scan.unfinished ? 'capture_scan_unfinished' : local;
};`)();

export function closedPointerRoots(tree, scan = null) {
  const roots = [], pending = [tree];
  let count = 0;
  while (pending.length) {
    const node = pending.pop();
    if (!node) return null;
    if (++count > 10000) {
      if (scan) scan.unfinished = true;
      return null;
    }
    for (const root of node.shadowRoots ?? []) {
      if (root.shadowRootType === 'closed') roots.push(root.backendNodeId);
      pending.push(root);
    }
    if (node.nodeName !== 'IFRAME' && node.nodeName !== 'FRAME') pending.push(...(node.children ?? []));
  }
  if (roots.length <= 200) return roots;
  if (scan) scan.unfinished = true;
  return null;
}

// Direct-driver compatibility scans name only open-root controls. Inspect
// otherwise invisible capture holders in a private world, failing closed on
// incomplete reads. Production handles inspect them in their existing world.
export async function closedPointerCaptureIsAbsent(session) {
  const { root } = await session.send('DOM.getDocument', { depth: -1, pierce: true });
  const roots = closedPointerRoots(root);
  if (!roots) return false;
  if (!roots.length) return true;
  const { frameTree } = await session.send('Page.getFrameTree');
  const { executionContextId } = await session.send('Page.createIsolatedWorld', { frameId: frameTree.frame.id, worldName: 'refine-pointer-admission' });
  for (const backendNodeId of roots) {
    const { object } = await session.send('DOM.resolveNode', { backendNodeId, executionContextId });
    if (!object?.objectId) return false;
    try {
      const reply = await session.send('Runtime.callFunctionOn', { objectId: object.objectId,
        functionDeclaration: `function () {
          const roots = [this]; let count = 0;
          for (let at = 0; at < roots.length; at++) for (const node of roots[at].querySelectorAll('*')) {
            if (++count > 10000 || node.hasPointerCapture(1)) return false;
            if (node.shadowRoot) roots.push(node.shadowRoot);
          }
          return true;
        }`, returnByValue: true, silent: true });
      if (reply.exceptionDetails || reply.result?.value !== true) return false;
    } finally { await session.send('Runtime.releaseObject', { objectId: object.objectId }).catch(() => {}); }
  }
  return true;
}

// ---------------------------------------------------------------------------
// Declarations run in the world. Each first asks for the engine: a world that
// lacks it answers { __apcMissing } and nothing of the caller's ran.

const kitDeclaration = method => `function (call) {
  const engine = globalThis.__apcAriaEngine;
  if (!engine || engine.version !== ${VERSION}) return { __apcMissing: true };
  return engine.kit.${method}(call);
}`;
const KIT = Object.freeze({
  locatorRead: kitDeclaration('locatorRead'),
  handleRead: kitDeclaration('handleRead'),
  inputStep: kitDeclaration('inputStep'),
  drop: `function (call) {
  const engine = globalThis.__apcAriaEngine;
  if (!engine || engine.version !== ${VERSION}) return { __apcMissing: true };
  engine.kit.drop(call.ids);
  return { value: true };
}`,
  closedStale: `function (call) {
  const engine = globalThis.__apcAriaEngine;
  if (!engine || engine.version !== ${VERSION}) return { __apcMissing: true };
  return { value: engine.kit.closedRootsStale(call.minimum) };
}`,
  closedScanned: `function () {
  const engine = globalThis.__apcAriaEngine;
  if (!engine || engine.version !== ${VERSION}) return { __apcMissing: true };
  return { value: engine.kit.closedRootsScanned() };
}`,
});
// `this` is an object the protocol resolved into the world (a shadow root,
// a frame's element): named, or added as a closed root.
const ADOPT = `function () {
  const engine = globalThis.__apcAriaEngine;
  if (!engine || engine.version !== ${VERSION}) return { __apcMissing: true };
  return { value: { h: engine.kit.put(this), element: this.nodeType === 1, preview: engine.kit.previewNode(this) } };
}`;
const ADD_CLOSED_ROOT = `function () {
  const engine = globalThis.__apcAriaEngine;
  if (!engine || engine.version !== ${VERSION}) return { __apcMissing: true };
  return { value: engine.kit.addClosedRoot(this) };
}`;
// The acted element's region (browser-kernel-aria-region.mjs), read by the
// vendored aria engine in the same world.
const REGION = `function (input) {
  const read = (${ariaRegionInPage});
  const answer = read.call(globalThis, input);
  return answer && answer.missing === 'engine' ? { __apcMissing: true } : answer;
}`;
// R4 piece 2: the select an act's row mirrors (src/browser-page-select-list.mjs), before the act by the target's handle,
// after it by the select's place. Its name, chosen index and option count only.
const MIRROR = `function (input) {
  const engine = globalThis.__apcAriaEngine;
  // (After the act the pressed row's handle is already let go: the region read keeps its target under the act's token.)
  const held = typeof input.token === 'string' ? globalThis.__apcAriaRegions?.get?.(input.token)?.target?.deref?.() ?? null : undefined;
  const node = held !== undefined ? held : input.handle === undefined ? null : engine && engine.version === ${VERSION} ? engine.kit.get(input.handle) : undefined;
  if (node === undefined) return { __apcMissing: true };
  if (node === null && input['at'] === undefined) return null;
  return (${selectMirrorInPage})(node, { at: input['at'] }, (${selectListRead}));
}`;
const OBJECT_OF = `function (call) {
  const engine = globalThis.__apcAriaEngine;
  return engine && engine.version === ${VERSION} ? engine.kit.get(call.h) : undefined;
}`;

// Playwright v1.63.0's injectedScript.setInputFiles, for files given as bytes
// (Apache-2.0): what it refuses is said as its words.
const SET_INPUT_FILE_BYTES = (node, payloads) => {
  if (node.nodeType !== Node.ELEMENT_NODE) return 'Node is not of type HTMLElement';
  if (node.nodeName !== 'INPUT') return 'Not an <input> element';
  if ((node.getAttribute('type') || '').toLowerCase() !== 'file') return 'Not an input[type=file] element';
  const transfer = new DataTransfer();
  for (const file of payloads) {
    const bytes = Uint8Array.from(atob(file.buffer), character => character.charCodeAt(0));
    transfer.items.add(new File([bytes], file.name, { type: file.mimeType }));
  }
  node.files = transfer.files;
  node.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
  node.dispatchEvent(new Event('change', { bubbles: true }));
  return true;
};

// A caller's page function, as Playwright sends it (client/jsHandle.ts):
// its source, and a method's shorthand made a function.
const sources = new WeakMap();
function functionSource(fn) {
  if (typeof fn === 'string') {
    // An expression, run as Playwright runs one: a function it evaluates to
    // is called.
    return `(...args) => { const value = (${fn}); return typeof value === 'function' ? value(...args) : value; }`;
  }
  if (typeof fn !== 'function') throw new IsolatedDomError('isolated_dom_input_invalid', 'a page function is required');
  const known = sources.get(fn);
  if (known) return known;
  let text = fn.toString();
  try {
    // eslint-disable-next-line no-new-func
    new Function(`(${text})`);
  } catch {
    text = text.startsWith('async ') ? `async function ${text.slice('async '.length)}` : `function ${text}`;
    // eslint-disable-next-line no-new-func
    try { new Function(`(${text})`); } catch { throw new IsolatedDomError('isolated_dom_input_invalid', 'Passed function is not well-serializable!'); }
  }
  sources.set(fn, text);
  return text;
}
const invokeDeclarations = new Map();
function invokeDeclaration(source) {
  let declaration = invokeDeclarations.get(source);
  if (declaration) return declaration;
  declaration = `function (call) {
  const engine = globalThis.__apcAriaEngine;
  if (!engine || engine.version !== ${VERSION}) return { __apcMissing: true };
  return engine.kit.invoke(call, (${source}));
}`;
  if (invokeDeclarations.size > 512) invokeDeclarations.clear();
  invokeDeclarations.set(source, declaration);
  return declaration;
}

// ONEPASS36 R0 transport. Parts are source-composed, never installed as a
// binding or persistent script. Placement/adjacency are the caller's proof
// obligations (P1/P7); the only permitted await is an explicitly declared head.
function stageDeclaration(parts) {
  const readers = parts.map(part => `(${functionSource(part.fn)})`).join(',\n');
  const mirrors = parts.map(part => part.mirror ? `(${functionSource(part.mirror)})` : 'null').join(',\n');
  return `${parts[0].async ? 'async ' : ''}function (call) {
    const engine = globalThis.__apcAriaEngine;
    if (!engine || engine.version !== ${VERSION}) return { beforeRun: true };
    const kit = engine.kit;
    const readers = [${readers}];
    const mirrors = [${mirrors}];
    // R-path JSON data is frozen by copy at its own boundary. Never invoke
    // getters/toJSON here: exotic shapes use their own CDP transport instead.
    const snapshot = (value, seen = new Set(), depth = 0) => {
      if (value === null || typeof value !== 'object') {
        if (['bigint', 'symbol', 'function'].includes(typeof value)) throw new Error('separate serialization');
        return value;
      }
      if (depth >= 64 || seen.has(value)) throw new Error('separate serialization');
      const array = Array.isArray(value);
      const proto = Object.getPrototypeOf(value);
      if (!array && proto !== Object.prototype && proto !== null) throw new Error('separate serialization');
      const copy = array ? new Array(value.length) : Object.create(null);
      seen.add(value);
      for (const key of Object.keys(value)) {
        const descriptor = Object.getOwnPropertyDescriptor(value, key);
        if (!descriptor || !('value' in descriptor)) throw new Error('separate serialization');
        Object.defineProperty(copy, key, { value: snapshot(descriptor.value, seen, depth + 1), enumerable: true, configurable: true, writable: true });
      }
      seen.delete(value);
      return copy;
    };
    const outcomes = [];
    const values = [];
    const stageStart = performance.now();
    let stopped = false;
    for (let index = 0; index < readers.length; index++) {
      if (stopped) { outcomes.push({ stopped: true }); continue; }
      const part = call.parts[index];
      const start = performance.now();
      let value, threw;
      try {
        const argument = part.path === 'I'
          ? kit.parseValue(part.arg, part.handles.map(id => kit.get(id))) : part.arg;
        value = readers[index](argument, values, kit, { token: call.token, part: index });
        ${parts[0].async ? 'if (part.async) value = await value; else ' : ''}if (part.path === 'I' && value && typeof value === 'object' && typeof value.then === 'function') {
          // A falsely declared sync reader cannot hold completed siblings
          // behind an await. Its result is unusable; today's reads take over.
          Promise.resolve(value).catch(() => {});
          outcomes.push({ stopped: true, ran: true }); stopped = true; continue;
        }
      } catch (error) { threw = kit.describeError(error); }
      let outcome;
      if (threw) outcome = { threw };
      else if (part.path === 'I') {
        let serialized;
        try { serialized = kit.serialize(value); } catch { serialized = undefined; }
        outcome = { value: serialized };
      } else {
        // Top-level specials have no result.value in today's R transport.
        const absent = value === undefined || typeof value === 'bigint' ||
          (typeof value === 'number' && (!Number.isFinite(value) || Object.is(value, -0)));
        try { outcome = absent ? { absent: true } : { value: snapshot(value) }; }
        catch { outcome = { stopped: true, ran: true }; stopped = true; }
      }
      if (!threw && !stopped && part.returnHandle) outcome.handle = kit.describeHandle(value, { token: call.token, part: index });
      if (!threw && !stopped && mirrors[index]) {
        try { outcome.stop = !!mirrors[index](value, values.concat([value])); stopped = outcome.stop; }
        catch { outcome = { stopped: true, ran: true }; stopped = true; }
      }
      const end = performance.now();
      if (end - start > part.budgetMs || (part.absoluteMs !== null && end - stageStart > part.absoluteMs)) {
        outcomes.push({ slow: true }); stopped = true; continue;
      }
      values.push(threw ? undefined : value);
      outcomes.push(outcome);
    }
    return { token: call.token, outcomes };
  }`;
}

let nextStageToken = 0;
// Read a decoded I-path outcome at its original consumer position. Fallback
// errors are kept by identity; only page-described errors use pageError.
export function isolatedStageValue(outcome) {
  if (outcome?.error) throw outcome.error;
  if (outcome?.threw) throw pageError(outcome.threw);
  if (outcome?.slow || outcome?.stopped) throw new IsolatedDomError('isolated_dom_timeout', 'stage part requires its separate read');
  return outcome?.value;
}

// ---------------------------------------------------------------------------
// Errors, as the driver words them (the phrases APC's modules read).

// A world gone before a call reached it (its document replaced): the call
// never ran, and may be made again in a world made for the current one.
const WORLD_STALE = /cannot find context with specified id|no execution context|could not find object with given id|cannot find object with id|session with given id not found|no frame (?:with|for) given id/iu;
// A world that went away while a call ran (a navigation, a detach): the
// call's own end, told as the driver tells it — never made again.
const WORLD_GONE = /execution context was destroyed|inspected target navigated or closed|target closed|session closed|not attached to an active page|frame (?:was|got) detached/iu;
// An object id names its process and its world: "<isolate>.<context>.<n>".
// Only an object whose first two parts are a world's own is in that world.
const worldPrefix = objectId => {
  const parts = `${objectId ?? ''}`.split('.');
  return parts.length === 3 ? `${parts[0]}.${parts[1]}` : null;
};
const NODE_GONE = /could not find node with given id|no node with given id|node with given id does not belong|node is detached from document|cannot find object with id|object reference chain is too long/iu;
function contextDestroyed() {
  return new IsolatedDomError('isolated_dom_context_destroyed', 'Execution context was destroyed, most likely because of a navigation');
}
function notAttached() {
  return new IsolatedDomError('isolated_dom_not_attached', 'Element is not attached to the DOM');
}
function pageError(described) {
  const error = new Error(`${described?.message ?? 'page function threw'}`);
  if (typeof described?.name === 'string' && described.name) error.name = described.name;
  if (typeof described?.stack === 'string' && described.stack) error.stack = described.stack;
  return error;
}
function timeoutError(api, timeoutMs, log) {
  // Keep input-delivery markers even when intermediate diagnostics are
  // omitted: a truncated log must not turn uncertain input into preparation.
  const markers = [
    log.findLastIndex(line => /^\s*performing \S+ action$/u.test(line)),
    log.findLastIndex(line => /^\s*\S+ action done$/u.test(line)),
  ].filter(index => index >= 4 && index < log.length - 20).sort((left, right) => left - right);
  const kept = log.length > 24
    ? [...log.slice(0, 4), '...', ...markers.map(index => log[index]), ...log.slice(-20)] : log;
  const lines = kept.length ? `\nCall log:\n${kept.map(line => `  - ${line}`).join('\n')}\n` : '';
  return new IsolatedDomError('isolated_dom_timeout', `${api}: Timeout ${timeoutMs}ms exceeded.${lines}`);
}
// The steps a timed-out act's error says it took (its "Call log").
const callLogOf = error => {
  const text = String(error?.message ?? '');
  const at = text.indexOf('Call log:\n');
  return at < 0 ? [] : text.slice(at + 'Call log:\n'.length).split('\n').map(line => line.replace(/^ {2}- /u, '')).filter(Boolean);
};
const timeoutOf = (options, fallbackMs) => {
  const given = options?.timeout;
  if (given === 0) return 60_000;
  return Number.isFinite(given) && given > 0 ? Math.min(given, 120_000) : fallbackMs;
};
const sleep = ms => new Promise(resolve => { const timer = setTimeout(resolve, ms); timer.unref?.(); });
const roundPoint = point => ({ x: (point.x * 100 | 0) / 100, y: (point.y * 100 | 0) / 100 });
const quadMiddle = quad => quad.reduce((sum, point) => ({ x: sum.x + point.x / 4, y: sum.y + point.y / 4 }), { x: 0, y: 0 });
const quadArea = quad => {
  let area = 0;
  for (let i = 0; i < quad.length; i += 1) {
    const p1 = quad[i];
    const p2 = quad[(i + 1) % quad.length];
    area += (p1.x * p2.y - p2.x * p1.y) / 2;
  }
  return Math.abs(area);
};
const quadToRect = quad => {
  const xs = quad.map(point => point.x);
  const ys = quad.map(point => point.y);
  return { x: Math.min(...xs), y: Math.min(...ys), width: Math.max(...xs) - Math.min(...xs), height: Math.max(...ys) - Math.min(...ys) };
};
const toQuad = raw => [{ x: raw[0], y: raw[1] }, { x: raw[2], y: raw[3] }, { x: raw[4], y: raw[5] }, { x: raw[6], y: raw[7] }];
// Whether a value holds one of the driver's own handles (never the layer's).
function holdsDriverHandle(value, depth = 0) {
  if (!value || typeof value !== 'object' || depth > 4) return false;
  if (value instanceof IsolatedHandle) return false;
  if (typeof value.asElement === 'function' && typeof value.evaluate === 'function') return true;
  if (Array.isArray(value)) return value.some(item => holdsDriverHandle(item, depth + 1));
  return Object.getPrototypeOf(value) === Object.prototype && Object.values(value).some(item => holdsDriverHandle(item, depth + 1));
}
// A value that crosses into the world: serialized as Playwright serializes
// an argument, with APC's handles by number.
function serializeArgument(arg, handles) {
  return serializeAsCallArgument(arg, value => {
    if (value instanceof IsolatedHandle) {
      handles.push(value);
      return { h: handles.length - 1 };
    }
    return { fallThrough: value };
  });
}

// ---------------------------------------------------------------------------

/**
 * The layer, over the runtime's channel:
 *   page()                         the current driver Page (its mouse, keyboard, frames)
 *   world(frame, untilMs)          { session, contextId, rootFrame } — APC's isolated world for the
 *                                  frame's current document; rootFrame: the frame whose view the
 *                                  session's coordinates are in (the page's main frame, or an
 *                                  out-of-process frame). Throws when there is none.
 *   forget(frame, world)           only the failed world may be invalidated
 *   owner(frame, untilMs)          { session, backendNodeId } of the element holding a child frame
 *                                  (in its parent's session), or null
 *   placement(frame, untilMs)      { x0, y0, scaleX, scaleY } of an out-of-process frame's view in
 *                                  the page's view, or null
 *   viewport(untilMs)              { width, height } of the page's view
 *   send(session, method, params, untilMs)   optional: the runtime's bounded send
 *   pierceClosed                   true for a driver whose selectors see closed shadow roots
 *   defaultTimeoutMs               the driver's default (1 s)
 */
export function createIsolatedDom(channel) {
  return new IsolatedDom(channel);
}

export class IsolatedDom {
  #channel;
  #pages = new WeakMap();
  #frames = new WeakMap();
  #worlds = new WeakMap();
  // A world being made for a frame: every caller waits on the one making.
  #making = new WeakMap();
  #closedScans = new WeakMap();
  #drops = new Map();
  #acts = null;

  constructor(channel) {
    if (!channel || typeof channel.page !== 'function' || typeof channel.world !== 'function') {
      throw new IsolatedDomError('isolated_dom_input_invalid', 'the isolated DOM needs a channel');
    }
    this.#channel = channel;
  }

  get defaultTimeoutMs() {
    return Number.isSafeInteger(this.#channel.defaultTimeoutMs) ? this.#channel.defaultTimeoutMs : DEFAULT_TIMEOUT_MS;
  }

  // The page, as APC's modules get it.
  page(driverPage = this.#channel.page()) {
    if (!driverPage) throw new IsolatedDomError('isolated_dom_unavailable', 'no page');
    let page = this.#pages.get(driverPage);
    if (!page) {
      page = new IsolatedPage(this, driverPage);
      this.#pages.set(driverPage, page);
    }
    return page;
  }

  frame(driverFrame) {
    if (!driverFrame) return null;
    if (driverFrame instanceof IsolatedFrame) return driverFrame;
    let frame = this.#frames.get(driverFrame);
    if (!frame) {
      frame = new IsolatedFrame(this, driverFrame);
      this.#frames.set(driverFrame, frame);
    }
    return frame;
  }

  // The driver object behind one of this layer's (a facade page, frame or
  // locator), else the value itself.
  static driverOf(value) {
    return value && typeof value === 'object' && value[DRIVER] ? value[DRIVER] : value;
  }

  // ---- the world ----
  async #world(frame, untilMs) {
    const driverFrame = frame[DRIVER];
    const known = this.#worlds.get(driverFrame);
    if (known) return known;
    if (typeof driverFrame.isDetached === 'function' && driverFrame.isDetached()) {
      throw new IsolatedDomError('isolated_dom_context_destroyed', 'Frame was detached');
    }
    // A child frame the runtime set aside as silent (it did not answer a
    // look: an advertisement holding its own thread) is not asked again for
    // a while; one being made a world for is waited on, never asked twice;
    // a child frame's world is made within 3 s of the caller's time, else the
    // frame is taken for silent.
    const main = driverFrame === this.#channel.page()?.mainFrame?.();
    if (!main && this.#channel.silent?.(driverFrame) === true) {
      throw new IsolatedDomError('isolated_dom_unavailable', 'no isolated world for the frame: it did not answer a look (silent)');
    }
    let making = this.#making.get(driverFrame);
    if (!making) {
      const until = main ? untilMs : Math.min(Number.isFinite(untilMs) ? untilMs : Infinity, Date.now() + 3_000);
      making = Promise.resolve().then(() => this.#channel.world(driverFrame, until));
      this.#making.set(driverFrame, making);
      making.finally(() => { if (this.#making.get(driverFrame) === making) this.#making.delete(driverFrame); }).catch(() => {});
    }
    let made;
    try {
      made = await making;
    } catch (error) {
      if (!main && /did not answer|unanswered|timeout/iu.test(`${error?.code ?? ''} ${error?.message ?? ''}`)) this.#channel.noteSilent?.(driverFrame);
      // (The page's own failure — its renderer, its close — is said as it
      // is; any other is no world for the frame.)
      const health = main && typeof error?.code === 'string' && error.code.startsWith('browser_kernel_')
        && !['browser_kernel_isolated_world_unavailable', 'browser_kernel_frame_unanswered'].includes(error.code);
      throw new IsolatedDomError(health ? error.code : 'isolated_dom_unavailable',
        `no isolated world for the frame: ${String(error?.message ?? error).split('\n')[0].slice(0, 160)}`);
    }
    // Its global object, by id: every call is made on it, so a call can only
    // ever run in this world or fail (an execution context id alone may name
    // another world of a later document's process).
    const prefix = worldPrefix(made?.objectId);
    if (!made?.session || !Number.isSafeInteger(made.contextId) || prefix === null) {
      throw new IsolatedDomError('isolated_dom_unavailable', 'no isolated world for the frame');
    }
    const world = { session: made.session, contextId: made.contextId, globalId: made.objectId, prefix,
      gridReaderWorld: made.gridReaderWorld, rootFrame: made.rootFrame ?? null, frame: driverFrame, installed: false,
      // (HOLDFUNCTIONS0106: the maker's own world record, where page functions may be held; the hold asks the maker.)
      heldWorld: made.heldWorld === undefined ? made : made.heldWorld };
    this.#worlds.set(driverFrame, world);
    return world;
  }

  #forget(frame, world) {
    const driverFrame = frame[DRIVER];
    if (this.#worlds.get(driverFrame) === world) this.#worlds.delete(driverFrame);
    try { this.#channel.forget?.(driverFrame, world); } catch {}
  }

  async #send(session, method, params, untilMs) {
    const until = Number.isFinite(untilMs) ? untilMs : Date.now() + CALL_CEILING_MS;
    if (typeof this.#channel.send === 'function') {
      try { return await this.#channel.send(session, method, params, until); }
      catch (cause) {
        // Normalize only this host transport's own deadline, before page
        // exception text is interpreted by call(). Preserve its original cause.
        if (cause?.message !== `${method} did not answer before its deadline (Timeout)`) throw cause;
        const error = new IsolatedDomError('isolated_dom_timeout', cause.message);
        Object.defineProperty(error, 'cause', { value: cause, configurable: true, writable: true });
        throw error;
      }
    }
    let timer = null;
    // THE CLOCK IS ASKED AT THE DISPATCH ITSELF, in the same step as the send: a request whose caller's time has passed does
    // not leave. The clock and the send are ONE queued step (nothing runs between them inside it), not a step of this
    // function: the driver library reads and parses the whole call stack on every send (50 frames), and a send made under
    // this seam's callers costs that on each call; from a queued step the stack is three frames (W5, run 30: the first click
    // +10 to +12 ms with the send made in the caller's step).
    const pending = Promise.resolve().then(() => {
      if (Date.now() >= until) throw new IsolatedDomError('isolated_dom_timeout', `${method} did not answer in time`);
      return session.send(method, params);
    });
    pending.catch(() => {});
    try {
      return await Promise.race([pending, new Promise((_, reject) => {
        timer = setTimeout(() => reject(new IsolatedDomError('isolated_dom_timeout', `${method} did not answer in time`)), Math.max(1, until - Date.now()));
        timer.unref?.();
      })]);
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
  }

  async #untilGridInstall(send, untilMs) {
    let timer;
    try {
      return await Promise.race([send(), new Promise((_, reject) => {
        timer = setTimeout(() => reject(new IsolatedDomError('isolated_dom_timeout', 'grid reader installation timed out')),
          Math.max(1, (untilMs ?? Date.now() + CALL_CEILING_MS) - Date.now()));
        timer.unref?.();
      })]);
    } finally { clearTimeout(timer); }
  }

  async #install(world, untilMs) {
    const reply = await this.#send(world.session, 'Runtime.callFunctionOn', {
      functionDeclaration: ARIA_ENGINE_INSTALL, objectId: world.globalId, arguments: [],
      returnByValue: true, awaitPromise: false, silent: true, userGesture: false, generatePreview: false,
    }, untilMs);
    if (reply?.exceptionDetails !== undefined) {
      throw new IsolatedDomError('isolated_dom_unavailable', 'the engine could not be installed in the isolated world');
    }
    world.installed = true;
  }

  // One call in a world, the engine installed first when it is missing.
  // `bound`: a handle's world (never another). Without one, a world gone
  // before the call ran is made again once for the frame's current document.
  // `used`: given an object, it is told the world the call ran in (a handle
  // made from the answer belongs to that world, whatever came after).
  async call(frame, declaration, argument, { untilMs, bound = null, objectId = null, used = null, gridReader = false } = {}) {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const world = bound ?? await this.#world(frame, untilMs);
      if (used) used.world = world;
      // (An object of another world is never called on: the world is stale.)
      if (objectId !== null && worldPrefix(objectId) !== world.prefix) throw contextDestroyed();
      let reply;
      try {
        // (A declaration the catalogue holds goes by the hold alone: its whole text is kept after one send, the grid reader in
        // it. The grid reader's own wire serves the declarations the catalogue does not hold.)
        const wire = gridReader && world.gridReaderWorld && !isHeldDeclaration(declaration)
          ? await gridReaderWire(world.gridReaderWorld, declaration, argument,
            send => this.#untilGridInstall(send, untilMs)) : null;
        // HOLDFUNCTIONS0106: held after its first whole send where the world is the engine's own; else today's send.
        // (The grid reader's wire, where it applies, is part of the request the hold is asked about: a wired declaration is not
        // a registered text, so it goes whole.)
        const request = { functionDeclaration: declaration, objectId: objectId ?? world.globalId,
          arguments: objectId === null ? [{ value: argument }] : [], ...wire,
          returnByValue: true, awaitPromise: true, silent: true, userGesture: false, generatePreview: false };
        const whole = params => this.#send(world.session, 'Runtime.callFunctionOn', params, untilMs);
        // (A wait for work shared with other callers ends at THIS caller's own time, with this seam's own error; the table is
        // made under the seam's ceiling, never under one caller's deadline.)
        const until = Number.isFinite(untilMs) ? untilMs : Date.now() + CALL_CEILING_MS;
        const bound = wait => { let timer = null;
          return Promise.race([wait, new Promise((_, reject) => { timer = setTimeout(() => reject(new IsolatedDomError('isolated_dom_timeout', 'a held page function was not ready in time')), Math.max(1, until - Date.now())); timer.unref?.(); })])
            .finally(() => { if (timer !== null) clearTimeout(timer); }); };
        const shared = params => this.#send(world.session, 'Runtime.callFunctionOn', params, undefined);
        // (The CLOCK, asked after every such wait and before every send made for this caller: a wait that ends in the same
        // turn as the caller's time, before its timer has run, does not let the caller run late.)
        const check = () => { if (Date.now() >= until) throw new IsolatedDomError('isolated_dom_timeout', 'a held page function was not ready in time'); };
        // (A STORE is sent so that its own end can be seen: this caller's time bounds the reply; the request goes on.)
        const attempt = params => {
          // (The clock and the send are one queued step here too: an attempt whose caller's time has passed ends unsent.)
          const pending = Promise.resolve().then(() => { check(); return world.session.send('Runtime.callFunctionOn', params); });
          pending.catch(() => {});
          return { reply: bound(pending), done: pending.then(() => {}, () => {}) }; };
        reply = await heldCall(world.heldWorld ?? null, request, whole, { check, bound, shared, attempt }) ?? await whole(request);
      } catch (error) {
        const why = String(error?.message ?? error);
        if (WORLD_STALE.test(why) && objectId === null) {
          if (bound !== null) throw contextDestroyed();
          this.#forget(frame, world);
          continue;
        }
        if (WORLD_GONE.test(why) || WORLD_STALE.test(why)) {
          if (bound === null) this.#forget(frame, world);
          throw contextDestroyed();
        }
        if (NODE_GONE.test(why)) throw notAttached();
        throw error;
      }
      if (reply?.exceptionDetails !== undefined) {
        const why = `${reply.exceptionDetails?.exception?.description ?? reply.exceptionDetails?.text ?? ''}`;
        if (WORLD_GONE.test(why) || WORLD_STALE.test(why)) {
          if (bound === null) this.#forget(frame, world);
          throw contextDestroyed();
        }
        throw pageError({ message: why.split('\n')[0] || 'isolated call threw' });
      }
      const value = reply?.result?.value;
      if (value && typeof value === 'object' && value.__apcMissing === true) {
        await this.#install(world, untilMs);
        continue;
      }
      return value;
    }
    throw new IsolatedDomError('isolated_dom_unavailable', 'no isolated world answered for the frame');
  }

  // ONEPASS36 R0: unused by existing readers. Each part supplies today's
  // separate read as fallback; its own catches/deadlines stay there. Returned
  // outcomes preserve completed values, including undefined. `adapt` is a
  // per-part host wrapper (R: stageReadAdapter); `verify` rechecks a mirror.
  // `cleanup` undoes state such as notice begin before replaying that part.
  // R0 creates no notice/act state itself. Every retained handle is token-owned.
  async stage(frame, parts, { bound = null, untilMs = Infinity } = {}) {
    if (!(Number.isFinite(untilMs) || untilMs === Infinity) || !Array.isArray(parts) || !parts.length || parts.some((part, index) =>
      !['I', 'R'].includes(part.path) || typeof part.fallback !== 'function' ||
      !Number.isFinite(part.budgetMs) || part.budgetMs < 0 ||
      (part.untilMs !== undefined && !Number.isFinite(part.untilMs)) ||
      (part.async && (index !== 0 || !Number.isFinite(part.untilMs) || parts.some(one => one.untilMs !== part.untilMs))) ||
      (part.returnHandle && part.path !== 'I') || (part.mirror && typeof part.verify !== 'function') ||
      (index > 0 && part.cleanup && typeof part.discard !== 'function'))) {
      throw new IsolatedDomError('isolated_dom_input_invalid', 'invalid stage contract');
    }
    const declaration = stageDeclaration(parts);
    const token = `stage-${++nextStageToken}`;
    const separate = new Map();
    const consumed = new Set();
    let world = bound, finished = false, abandoned = false, mayHaveRun = false;
    let stageOutcomes = null, abandonedFrom = 0;
    const timers = [];
    // Capture rejection in the outcome, so it is thrown at today's consumer
    // position, not by the speculative transport. No new error normalization.
    const fallback = index => {
      if (!separate.has(index)) separate.set(index, (async () => {
        try {
          if (mayHaveRun && (!stageOutcomes?.[index]?.stopped || stageOutcomes[index].ran)) await parts[index].cleanup?.();
          const value = await parts[index].fallback();
          if (parts[index].returnHandle && value?.handle instanceof IsolatedHandle)
            return { value: value.value, handle: value.handle, separate: true };
          return { value, ...(value instanceof IsolatedHandle ? { handle: value } : {}), separate: true };
        } catch (error) { return { error, separate: true }; }
      })());
      return separate.get(index);
    };
    const replay = async (from, outcomes = []) => {
      for (let index = from; index < parts.length; index++) {
        consumed.add(index);
        const outcome = await fallback(index);
        outcomes.push(outcome);
        if (outcome.error) {
          while (outcomes.length < parts.length) outcomes.push({ stopped: true });
          break;
        }
      }
      return { token, outcomes, stageOutcomes, fallback: true, release };
    };
    const release = (from = 0) => {
      if (!world || !mayHaveRun) return;
      // Direct send: never install/retry in a vanished world during cleanup.
      this.#send(world.session, 'Runtime.callFunctionOn', {
        functionDeclaration: `function (call) {
          const engine = globalThis.__apcAriaEngine;
          if (engine && engine.version === ${VERSION}) engine.kit.dropStage(call.token, call.from);
        }`, objectId: world.globalId, arguments: [{ value: { token, from } }],
        returnByValue: true, awaitPromise: false, silent: true, userGesture: false, generatePreview: false,
      }, Date.now() + 5_000).catch(() => {});
    };
    try {
      // A cold world goes straight to today's transport. Do not create a
      // world or install the kit ahead of the first (possibly R-path) read.
      world ??= this.#worlds.get(frame[DRIVER]);
      if (!world) return await replay(0);
      let argumentsForParts;
      try {
        argumentsForParts = parts.map(part => {
          const handles = [];
          const arg = part.path === 'I' ? serializeArgument(part.arg, handles) : part.arg;
          if (handles.some(handle => handle.disposed || handle.world !== world)) throw new Error('separate argument context');
          return { arg, handles: handles.map(handle => handle.id) };
        });
      } catch { return await replay(0); }
      const sentAt = Date.now();
      let cumulative = 0;
      const deadlines = parts.map(part => {
        cumulative += part.budgetMs;
        return Math.min(sentAt + cumulative, part.untilMs ?? Infinity, untilMs);
      });
      const hostUntil = Math.min(sentAt + cumulative, untilMs, ...parts.map(part => part.untilMs ?? Infinity));
      const wire = parts.map((part, index) => ({ path: part.path, ...argumentsForParts[index], budgetMs: part.budgetMs,
        absoluteMs: Number.isFinite(Math.min(part.untilMs ?? Infinity, untilMs))
          ? Math.max(0, Math.min(part.untilMs ?? Infinity, untilMs) - sentAt) : null,
        async: part.async === true, returnHandle: part.returnHandle === true }));
      // Use the raw session promise as the late-answer witness. #send's host
      // deadline would hide that answer and prevent per-part liveness repair.
      mayHaveRun = true;
      const pending = Promise.resolve().then(() => world.session.send('Runtime.callFunctionOn', {
        functionDeclaration: declaration, objectId: world.globalId, arguments: [{ value: { token, parts: wire } }],
        returnByValue: true, awaitPromise: parts[0].async === true, silent: true, userGesture: false, generatePreview: false,
      }));
      pending.catch(() => {});
      pending.finally(() => { if (abandoned) release(abandonedFrom); }).catch(() => {});
      // P4 default S2: host-only shadow reads; never a page timer. They use
      // today's individual transport, and their promises are reused on replay.
      for (let index = 1; index < parts.length; index++) {
        timers.push(setTimeout(() => { if (!finished) fallback(index); }, Math.max(0, deadlines[index - 1] - Date.now())));
      }
      let hostExpired = false;
      const timeout = new Promise(resolve => {
        timers.push(setTimeout(() => { hostExpired = true; resolve(null); }, Math.max(0, hostUntil - Date.now())));
      });
      let reply;
      try { reply = await Promise.race([pending, timeout]); } catch (error) {
        if (WORLD_GONE.test(String(error?.message ?? error)) || WORLD_STALE.test(String(error?.message ?? error))) mayHaveRun = false;
        reply = null;
      }
      finished = true;
      for (const timer of timers) clearTimeout(timer);
      if (hostExpired) for (let index = 0; index < parts.length; index++) {
        if (deadlines[index] <= Date.now() && parts[index].adapt) {
          try { await parts[index].adapt({ slow: true }, { answered: pending }); } catch { /* today's separate wrapper decides the result */ }
        }
      }
      const envelope = reply?.result?.value;
      if (envelope?.beforeRun) mayHaveRun = false;
      if (!envelope || envelope.beforeRun || reply.exceptionDetails || envelope.token !== token ||
        !Array.isArray(envelope.outcomes) || envelope.outcomes.length !== parts.length) {
        abandoned = true;
        release();
        return await replay(0);
      }
      stageOutcomes = envelope.outcomes.map(outcome => ({ ...outcome }));
      const outcomes = envelope.outcomes.map((outcome, index) => {
        if (!('value' in outcome) && !outcome.absent && !outcome.handle) return outcome;
        const value = parts[index].path === 'I' ? parseEvaluationResultValue(outcome.value) : outcome.value;
        return { ...outcome, value, ...(outcome.handle ? {
          handle: new IsolatedHandle(this, frame, world, outcome.handle.h, outcome.handle),
        } : {}) };
      });
      for (let index = 0; index < outcomes.length; index++) {
        const outcome = outcomes[index];
        if (outcome.stopped) continue;
        if (parts[index].adapt) {
          try { outcome.value = await parts[index].adapt(outcome, { answered: pending }); }
          catch (error) { outcome.error = error; }
        }
      }
      let verified = false;
      try { verified = !parts.some((part, index) => part.mirror && 'stop' in outcomes[index] &&
        !!part.verify(outcomes[index].value) !== outcomes[index].stop); } catch { /* mismatch: replay */ }
      if (!verified) {
        abandoned = true; release(); return await replay(0);
      }
      const firstFallback = outcomes.findIndex(outcome => outcome.slow || outcome.stopped);
      // A pure mirror stop is a host branch, not an invitation to run the
      // other branch. The caller re-runs its decision on the returned value.
      const branchStop = outcomes.some(outcome => outcome.stop === true);
      if (firstFallback >= 0 && !branchStop) {
        abandoned = true; abandonedFrom = firstFallback; release(firstFallback);
        return await replay(firstFallback, outcomes.slice(0, firstFallback));
      }
      return { token, outcomes, stageOutcomes, fallback: false, release };
    } finally {
      finished = true;
      for (const timer of timers) clearTimeout(timer);
      // Every exit owns its unused shadows, including a partial replay or
      // an earlier separate error. Stateful shadows supply an exact discard;
      // ordinary retained values can dispose their own handles by default.
      for (const [index, pendingShadow] of separate) if (!consumed.has(index)) {
        pendingShadow.then(outcome => {
          if (parts[index].discard) return parts[index].discard(outcome);
          if (outcome.handle instanceof IsolatedHandle) return outcome.handle.dispose();
          const value = outcome.value;
          if (value instanceof IsolatedHandle) return value.dispose();
          if (value?.handle instanceof IsolatedHandle) return value.handle.dispose();
        }).catch(() => {});
      }
    }
  }

  // An element's object in its world, for the protocol's DOM commands; let
  // go by `release`.
  async objectOf(handle, untilMs) {
    const world = handle.world;
    let reply;
    try {
      reply = await this.#send(world.session, 'Runtime.callFunctionOn', {
        functionDeclaration: OBJECT_OF, objectId: world.globalId, arguments: [{ value: { h: handle.id } }],
        returnByValue: false, awaitPromise: false, silent: true, userGesture: false, generatePreview: false,
      }, untilMs);
    } catch (error) {
      const why = String(error?.message ?? error);
      if (WORLD_GONE.test(why) || WORLD_STALE.test(why)) throw contextDestroyed();
      throw error;
    }
    const objectId = reply?.result?.objectId;
    if (typeof objectId !== 'string') throw new IsolatedDomError('isolated_dom_disposed', 'JSHandle is disposed');
    if (worldPrefix(objectId) !== world.prefix) {
      this.#send(world.session, 'Runtime.releaseObject', { objectId }, Date.now() + 5_000).catch(() => {});
      throw contextDestroyed();
    }
    return { objectId, release: () => { this.#send(world.session, 'Runtime.releaseObject', { objectId }, Date.now() + 5_000).catch(() => {}); } };
  }

  // A protocol DOM command on a handle's element.
  async domCommand(handle, method, params, untilMs, { backendNodeId = null } = {}) {
    // ONEPASS36 R0: opt-in retained identity. The command stays in the same
    // position and on the same session; in particular its original error is
    // NOT converted to contextDestroyed(). Existing callers use objectOf.
    if (backendNodeId !== null) {
      if (!Number.isSafeInteger(backendNodeId) || backendNodeId <= 0)
        throw new IsolatedDomError('isolated_dom_input_invalid', 'invalid backend node id');
      const { objectId: _objectId, nodeId: _nodeId, ...rest } = params ?? {};
      return await this.#send(handle.world.session, method, { ...rest, backendNodeId }, untilMs);
    }
    const { objectId, release } = await this.objectOf(handle, untilMs);
    try {
      return await this.#send(handle.world.session, method, { ...params, objectId }, untilMs);
    } finally {
      release();
    }
  }

  // An object the protocol resolved into a world (by backend node id), named.
  async adopt(frame, world, backendNodeId, untilMs) {
    let resolved;
    try {
      resolved = await this.#send(world.session, 'DOM.resolveNode', { backendNodeId, executionContextId: world.contextId }, untilMs);
    } catch (error) {
      const why = String(error?.message ?? error);
      // (A node of another document than the world's: the world is the one
      // made for the frame's previous document — made again by the caller.)
      if (WORLD_GONE.test(why) || WORLD_STALE.test(why) || /does not belong to the document/iu.test(why)) throw contextDestroyed();
      if (NODE_GONE.test(why)) return null;
      throw error;
    }
    const objectId = resolved?.object?.objectId;
    if (typeof objectId !== 'string') return null;
    // Resolved by a context id: only an object in this very world (its
    // process's and its own) is ever named; another is let go unused.
    if (worldPrefix(objectId) !== world.prefix) {
      this.#send(world.session, 'Runtime.releaseObject', { objectId }, Date.now() + 5_000).catch(() => {});
      throw contextDestroyed();
    }
    try {
      const named = await this.call(frame, ADOPT, null, { untilMs, bound: world, objectId });
      if (!named?.value) return null;
      return new IsolatedHandle(this, frame, world, named.value.h, { element: named.value.element, preview: named.value.preview });
    } finally {
      this.#send(world.session, 'Runtime.releaseObject', { objectId }, Date.now() + 5_000).catch(() => {});
    }
  }

  // The world a frame's calls go to now (for handles made from its answers).
  worldOf(frame, untilMs) { return this.#world(frame, untilMs); }
  // A world found gone by a caller: made again next time.
  forgetWorld(frame, world) { this.#forget(frame, world); }

  // ---- the acts an op makes (the shadow `effect`) ----
  // Armed by the runtime around an op; each act's element has its region read
  // just before the act's input, and again when the runtime asks (after the
  // op). Up to `limit` acts; an element acted on twice is read once.
  armActs(limit = 4, { lineage = false } = {}) { this.#acts = { limit, lineage, list: [] }; }
  takeActs() {
    const acts = this.#acts;
    this.#acts = null;
    return acts?.list ?? [];
  }
  async noteAct(handle) {
    const acts = this.#acts;
    if (!acts || acts.list.length >= acts.limit) return;
    if (acts.list.some(entry => entry.world === handle.world && entry.handleId === handle.id)) return;
    const entry = { frame: handle.frame, world: handle.world, handleId: handle.id, before: null, source: null };
    acts.list.push(entry);
    // Exposure to A-3's region evidence, even if unreadable or positive.
    // No additional witness call: a caller timeout cannot stop renderer work,
    // and a queued witness could delay input or its confirming region read.
    markFired(currentOp(), 'A3.witness');
    try {
      entry.before = await this.call(handle.frame, REGION, { version: ARIA_ENGINE_VERSION, handle: handle.id, follow: true, lineage: acts.lineage === true },
        { untilMs: Date.now() + 1_500, bound: handle.world });
    } catch { entry.before = null; }
    // A small second isolated read witnesses the source surface immediately
    // before input. It is deliberately independent of navigation history;
    // missing/late data simply disables lineage.
    if (acts.lineage === true && entry.before?.ok === true) {
      try {
        // Dynamic import avoids the facets -> isolated-dom -> tasklook module
        // initialization cycle; the reader still executes only in this
        // isolated world and before input.
        const { taskLookInDocument } = await import('./browser-page-tasklook.mjs');
        entry.source = await this.call(handle.frame, taskLookInDocument, { frameOnly: true, answers: [], budgetMs: 50 },
          { untilMs: Date.now() + 50, bound: handle.world });
      } catch { entry.source = null; }
    }
  }
  // An act's region again (by the token its first read returned); null with
  // `gone` when its document went away.
  async regionAgain(entry, untilMs) {
    if (!entry?.before?.ok || typeof entry.before.token !== 'string') return { after: null, gone: false };
    try {
      const after = await this.call(entry.frame, REGION, { version: ARIA_ENGINE_VERSION, token: entry.before.token },
        { untilMs, bound: entry.world });
      // (R4 piece 2: AFTER the act only, never before input: the select the pressed row's page-drawn list mirrors, its name
      // and chosen index. The change itself is the region diff's own; this read only names the field.)
      const mirrorAfter = after?.ok ? await this.call(entry.frame, MIRROR, { token: entry.before.token }, { untilMs, bound: entry.world }).catch(() => null) : null;
      return { after: after?.ok ? after : null, gone: false, ...(mirrorAfter && Number.isSafeInteger(mirrorAfter.at) ? { mirrorAfter } : {}),
        ...(after?.why === 'target_gone' ? { targetGone: true } : {}) };
    } catch (error) {
      return { after: null, gone: error?.code === 'isolated_dom_context_destroyed' };
    }
  }

  // Handles let go together: one call per world per turn, never one each
  // (a scan hands back thousands).
  drop(frame, world, id) {
    let pending = this.#drops.get(world);
    if (!pending) {
      pending = { frame, ids: [] };
      this.#drops.set(world, pending);
      setImmediate(() => {
        this.#drops.delete(world);
        this.call(frame, KIT.drop, { ids: pending.ids }, { untilMs: Date.now() + 5_000, bound: world }).catch(() => {});
      });
    }
    pending.ids.push(id);
  }

  // ---- closed shadow roots (patchright reads a page through them) ----
  // The frame's closed roots handed to its world's kit, once per new batch
  // of elements (at most every 750 ms unless a query found nothing).
  async refreshClosedRoots(frame, untilMs, { found = true } = {}) {
    if (this.#channel.pierceClosed !== true) return;
    const world = await this.#world(frame, untilMs);
    const last = this.#closedScans.get(world) ?? 0;
    if (found && Date.now() - last < 750) return;
    const stale = await this.call(frame, KIT.closedStale, { minimum: 1 }, { untilMs, bound: world }).catch(() => null);
    if (stale?.value !== true) return;
    this.#closedScans.set(world, Date.now());
    let described;
    try {
      const documentHandle = await this.call(frame, invokeDeclaration('() => document'), { returnHandle: true, args: [] }, { untilMs, bound: world });
      const handle = new IsolatedHandle(this, frame, world, documentHandle.handle.h, { element: false });
      try {
        described = await this.domCommand(handle, 'DOM.describeNode', { depth: -1, pierce: true }, untilMs);
      } finally {
        handle.dispose().catch(() => {});
      }
    } catch { return; }
    const closed = [];
    const walk = (node, depth) => {
      if (!node || typeof node !== 'object' || depth > 400 || closed.length > 200) return;
      for (const shadow of node.shadowRoots ?? []) {
        if (shadow.shadowRootType === 'closed' && Number.isSafeInteger(shadow.backendNodeId)) closed.push(shadow.backendNodeId);
        walk(shadow, depth + 1);
      }
      // Another document (a frame's) is that frame's to read.
      if (node.nodeName !== 'IFRAME' && node.nodeName !== 'FRAME') for (const child of node.children ?? []) walk(child, depth + 1);
    };
    walk(described?.node, 0);
    for (const backendNodeId of closed) {
      try {
        const resolved = await this.#send(world.session, 'DOM.resolveNode', { backendNodeId, executionContextId: world.contextId }, untilMs);
        const objectId = resolved?.object?.objectId;
        if (typeof objectId !== 'string') continue;
        if (worldPrefix(objectId) !== world.prefix) {
          this.#send(world.session, 'Runtime.releaseObject', { objectId }, Date.now() + 5_000).catch(() => {});
          return;
        }
        try { await this.call(frame, ADD_CLOSED_ROOT, null, { untilMs, bound: world, objectId }); } finally {
          this.#send(world.session, 'Runtime.releaseObject', { objectId }, Date.now() + 5_000).catch(() => {});
        }
      } catch {}
    }
    await this.call(frame, KIT.closedScanned, null, { untilMs, bound: world }).catch(() => {});
  }

  // ---- evaluation ----
  // fn(receiver, arg) — the receiver a handle, or what `selector` names now
  // (`all`: every match; else the one, strict unless `strict: false`; none:
  // MISSING) — or fn(arg).
  async evaluate(frame, fn, arg, { receiver = null, returnHandle = false, returnValue = false, untilMs, selector = null, all = false, strict = true } = {}) {
    const handles = [];
    const serialized = arg === undefined ? [] : [serializeArgument(arg, handles)];
    const bound = receiver?.world ?? handles[0]?.world ?? null;
    for (const handle of [receiver, ...handles]) {
      if (handle && bound && handle.world !== bound) throw new IsolatedDomError('isolated_dom_input_invalid', 'JSHandles can be evaluated only in the context they were created!');
      if (handle?.disposed) throw new IsolatedDomError('isolated_dom_disposed', 'JSHandle is disposed');
    }
    const used = {};
    const answer = await this.call(receiver?.frame ?? frame, invokeDeclaration(functionSource(fn)), {
      args: serialized, handles: handles.map(handle => handle.id), receiver: receiver?.id ?? null, returnHandle,
      ...(returnHandle && returnValue ? { returnValue: true } : {}),
      ...(typeof selector === 'string' ? { selector, all: all === true, strict: strict !== false } : {}),
    }, { untilMs, bound, used, gridReader: isComposedPageFunction(fn) });
    if (answer?.missing) return MISSING;
    if (answer?.error) throw pageError(answer.error);
    if (returnHandle) {
      const handle = new IsolatedHandle(this, receiver?.frame ?? frame, used.world, answer.handle.h, answer.handle);
      return returnValue ? { handle, value: parseEvaluationResultValue(answer?.value) } : handle;
    }
    const value = parseEvaluationResultValue(answer?.value);
    // A page-side function that sets a value and fires its input events declares itself (INPUT_SETTER): its true result is input.
    if (fn?.[INPUT_SETTER] === true && value === true) noteInputDispatched();
    return value;
  }

  // ---- navigations an input starts (Playwright v1.63.0
  // FrameManager.waitForSignalsCreatedBy: a main-frame navigation the input
  // requested is waited for until it commits, within the act's time) ----
  async navigationMark(untilMs) {
    try { return await this.#channel.navigation?.mark(untilMs) ?? null; } catch { return null; }
  }
  // 'none' | 'committed' | 'timeout'
  async navigationSettle(mark, untilMs) {
    if (!mark) return 'none';
    try { return await this.#channel.navigation.settle(mark, untilMs); } catch { return 'none'; }
  }

  // ---- input (trusted: the driver's mouse and keyboard) ----
  get mouse() { return recipeInputDevice(countedDevice(this.#channel.page(), 'mouse')); }
  get keyboard() { return recipeInputDevice(countedDevice(this.#channel.page(), 'keyboard')); }
  viewport(untilMs) { return this.#channel.viewport?.(untilMs) ?? null; }
  owner(frame, untilMs) { return this.#channel.owner?.(frame[DRIVER], untilMs) ?? null; }
  placement(driverFrame, untilMs) { return this.#channel.placement?.(driverFrame, untilMs) ?? null; }
  mainDriverFrame() { return this.#channel.page().mainFrame(); }
  // WINDOWGROW: the channel's optional hook before a bring-into-view; undefined when it has none or declines at once.
  beforeReveal(handle, untilMs) {
    if (typeof this.#channel.reveal !== 'function') return undefined;
    try { return this.#channel.reveal(handle, untilMs); } catch { return undefined; }
  }
}

// ---------------------------------------------------------------------------
// Element and value handles.

let nativeListenerRead = 0;
export class IsolatedHandle {
  #dom;
  #frame;
  #world;
  #id;
  #element;
  #preview;
  #disposed = false;

  constructor(dom, frame, world, id, { element = false, preview = '' } = {}) {
    this.#dom = dom;
    this.#frame = frame;
    this.#world = world;
    this.#id = id;
    this.#element = element === true;
    this.#preview = typeof preview === 'string' ? preview : '';
  }

  get world() { return this.#world; }
  get id() { return this.#id; }
  get frame() { return this.#frame; }
  get disposed() { return this.#disposed; }
  toString() { return `JSHandle@${this.#preview || (this.#element ? 'node' : 'object')}`; }

  #until(options, fallbackMs = CALL_CEILING_MS) { return Date.now() + timeoutOf(options, fallbackMs); }
  #live() {
    if (this.#disposed) throw new IsolatedDomError('isolated_dom_disposed', 'JSHandle is disposed');
  }

  asElement() { return this.#element ? this : null; }
  // Custom trusted-input actuators use the same effect witness as click().
  noteAct() { this.#live(); return this.#dom.noteAct(this); }
  // (Asynchronous, as the driver's is.)
  async ownerFrame() { return this.#frame; }
  // The frame this element holds (an iframe's or a frame's), as the driver's
  // contentFrame answers: among this handle's own frame's children, the one
  // whose owner element (the protocol's DOM.getFrameOwner, as frameElement
  // reads it, in this same parent document) is this very node; null for any
  // other element. Nothing runs in any page world to find it (H9: the
  // credential broker's frame pins read through this layer).
  async contentFrame() {
    this.#live();
    const until = Date.now() + CALL_CEILING_MS;
    const described = await this.#dom.domCommand(this, 'DOM.describeNode', { depth: 0 }, until);
    const node = described?.node;
    if (!Number.isSafeInteger(node?.backendNodeId) || !/^(?:iframe|frame)$/iu.test(`${node.nodeName ?? ''}`)) return null;
    for (const child of this.#frame.childFrames()) {
      if (child.isDetached()) continue;
      const owner = await this.#dom.owner(child, until);
      if (owner?.backendNodeId === node.backendNodeId) return child;
    }
    return null;
  }

  async dispose() {
    if (this.#disposed) return;
    this.#disposed = true;
    this.#dom.drop(this.#frame, this.#world, this.#id);
  }

  evaluate(fn, arg) { this.#live(); return this.#dom.evaluate(this.#frame, fn, arg, { receiver: this }); }
  evaluateHandle(fn, arg) { this.#live(); return this.#dom.evaluate(this.#frame, fn, arg, { receiver: this, returnHandle: true }); }
  jsonValue() { return this.evaluate(value => value); }
  getProperty(name) { return this.evaluateHandle((value, key) => value[key], name); }
  async getProperties() {
    const names = await this.evaluate(value => (value && typeof value === 'object' ? Object.keys(value) : []));
    const map = new Map();
    for (const name of names) map.set(name, await this.getProperty(name));
    return map;
  }

  // ---- reads ----
  async #read(op, arg) {
    this.#live();
    const answer = await this.#dom.call(this.#frame, KIT.handleRead, { handle: this.#id, op, arg }, { untilMs: this.#until(null), bound: this.#world });
    if (answer?.error) throw pageError(answer.error);
    return answer?.value;
  }
  getAttribute(name) { return this.#read('getAttribute', name); }
  textContent() { return this.#read('textContent'); }
  innerText() { return this.#read('innerText'); }
  innerHTML() { return this.#read('innerHTML'); }
  inputValue() { return this.#read('inputValue'); }
  async isVisible() { try { return await this.#read('state', 'visible'); } catch { return false; } }
  async isHidden() { return !(await this.isVisible()); }
  isEnabled() { return this.#read('state', 'enabled'); }
  isDisabled() { return this.#read('state', 'disabled'); }
  isEditable() { return this.#read('state', 'editable'); }
  isChecked() { return this.#read('state', 'checked'); }
  ariaSnapshot() { return this.#read('ariaSnapshot'); }

  // Native metadata only: an isolated-world wrapper does not expose the
  // page's registered listeners. Resolve the SAME backend node in its default
  // world without evaluating code there, then inspect its own listeners only.
  async hasEventListener(type, { timeout = 500 } = {}) {
    this.#live();
    const until = this.#until({ timeout });
    const described = await this.#dom.domCommand(this, 'DOM.describeNode', { depth: 0 }, until);
    const backendNodeId = described?.node?.backendNodeId;
    if (!Number.isSafeInteger(backendNodeId)) throw new IsolatedDomError('isolated_dom_node_unavailable', 'listener node unavailable');
    const session = this.#world.session;
    const objectGroup = `apc-node-listeners-${this.#world.contextId}-${this.#id}-${++nativeListenerRead}`;
    let closed = false;
    const release = () => session.send('Runtime.releaseObjectGroup', { objectGroup }).catch(() => {});
    const send = (method, params) => {
      const left = until - Date.now();
      if (left <= 0) throw new IsolatedDomError('isolated_dom_timeout', 'listener metadata deadline ended');
      let timer;
      const pending = session.send(method, params);
      pending.then(() => { if (closed) release(); }, () => {});
      return Promise.race([pending, new Promise((_, reject) => {
        timer = setTimeout(() => reject(new IsolatedDomError('isolated_dom_timeout', 'listener metadata deadline ended')), left);
      })]).finally(() => clearTimeout(timer));
    };
    try {
      const resolved = await send('DOM.resolveNode', { backendNodeId, objectGroup });
      if (!resolved?.object?.objectId) throw new IsolatedDomError('isolated_dom_node_unavailable', 'listener node unavailable');
      const reply = await send('DOMDebugger.getEventListeners', { objectId: resolved.object.objectId, depth: 0 });
      if (!Array.isArray(reply?.listeners)) throw new IsolatedDomError('isolated_dom_node_unavailable', 'listener metadata unavailable');
      return reply.listeners.some(listener => type === null || (Array.isArray(type) ? type.includes(listener.type) : listener.type === type));
    } finally { closed = true; release(); }
  }

  // Inspect an array of exact isolated-world nodes with native metadata only.
  // A single incomplete property or protocol read invalidates the whole set.
  async ownEventListenerIndices(types, { timeout = 500 } = {}) {
    this.#live();
    const until = this.#until({ timeout }), session = this.#world.session;
    const objectGroup = `apc-node-listeners-bulk-${this.#world.contextId}-${this.#id}-${++nativeListenerRead}`;
    const wrappers = [];
    let closed = false, array = null;
    const release = () => session.send('Runtime.releaseObjectGroup', { objectGroup }).catch(() => {});
    const send = (method, params) => {
      const left = until - Date.now();
      if (left <= 0) throw new IsolatedDomError('isolated_dom_timeout', 'listener metadata deadline ended');
      let timer;
      const pending = session.send(method, params);
      pending.then(reply => {
        if (!closed) return;
        if (method === 'Runtime.getProperties') for (const item of reply?.result ?? []) {
          if (item.value?.objectId) session.send('Runtime.releaseObject', { objectId: item.value.objectId }).catch(() => {});
        }
        release();
      }, () => {});
      return Promise.race([pending, new Promise((_, reject) => {
        timer = setTimeout(() => reject(new IsolatedDomError('isolated_dom_timeout', 'listener metadata deadline ended')), left);
      })]).finally(() => clearTimeout(timer));
    };
    try {
      array = await this.#dom.objectOf(this, until);
      const properties = await send('Runtime.getProperties', { objectId: array.objectId, ownProperties: true });
      for (const item of [...(properties?.result ?? []), ...(properties?.internalProperties ?? [])]) {
        if (item.value?.objectId) wrappers.push(item.value.objectId);
      }
      const length = properties?.result?.find(item => item.name === 'length')?.value?.value;
      if (!Number.isSafeInteger(length) || length < 0) throw new Error('invalid listener node array');
      const indexed = (properties.result ?? []).filter(item => /^(?:0|[1-9]\d*)$/u.test(item.name));
      if (indexed.length !== length || indexed.some(item => !item.value?.objectId || Number(item.name) >= length))
        throw new Error('incomplete listener node array');
      const results = await Promise.all(indexed.map(async item => {
        const described = await send('DOM.describeNode', { objectId: item.value.objectId, depth: 0 });
        const backendNodeId = described?.node?.backendNodeId;
        if (!Number.isSafeInteger(backendNodeId)) throw new Error('listener node unavailable');
        const resolved = await send('DOM.resolveNode', { backendNodeId, objectGroup });
        if (!resolved?.object?.objectId) throw new Error('listener node unavailable');
        const reply = await send('DOMDebugger.getEventListeners', { objectId: resolved.object.objectId, depth: 0 });
        if (!Array.isArray(reply?.listeners)) throw new Error('listener metadata unavailable');
        return reply.listeners.some(listener => types.includes(listener.type)) ? Number(item.name) : null;
      }));
      return results.filter(index => index !== null).sort((a, b) => a - b);
    } finally {
      closed = true;
      array?.release();
      for (const objectId of wrappers) session.send('Runtime.releaseObject', { objectId }).catch(() => {});
      release();
    }
  }

  // Playwright v1.63.0 crPage.getBoundingBox: the border quad, in the page's
  // view (an out-of-process frame's placement added).
  async boundingBox(options = null) {
    this.#live();
    const untilMs = this.#until(options);
    let model;
    try {
      model = await this.#dom.domCommand(this, 'DOM.getBoxModel', {}, untilMs);
    } catch (error) {
      if (error?.code === 'isolated_dom_context_destroyed') throw error;
      return null;
    }
    const quad = model?.model?.border;
    if (!Array.isArray(quad) || quad.length < 8) return null;
    const rect = quadToRect(toQuad(quad));
    return this.#toPage(rect, untilMs);
  }

  async #toPage(rect, untilMs) {
    const root = this.#world.rootFrame;
    if (!root || root === this.#dom.mainDriverFrame()) return rect;
    const place = await this.#dom.placement(root, untilMs);
    if (!place) return null;
    return { x: place.x0 + rect.x * place.scaleX, y: place.y0 + rect.y * place.scaleY, width: rect.width * place.scaleX, height: rect.height * place.scaleY };
  }

  async #quadsInPage(untilMs) {
    let reply;
    try {
      reply = await this.#dom.domCommand(this, 'DOM.getContentQuads', {}, untilMs);
    } catch (error) {
      if (error?.code === 'isolated_dom_context_destroyed' || error?.code === 'isolated_dom_not_attached') return 'error:notconnected';
      return null;
    }
    const quads = (reply?.quads ?? []).filter(raw => Array.isArray(raw) && raw.length >= 8).map(toQuad);
    const root = this.#world.rootFrame;
    if (!root || root === this.#dom.mainDriverFrame()) return quads;
    const place = await this.#dom.placement(root, untilMs);
    if (!place) return null;
    return quads.map(quad => quad.map(point => ({ x: place.x0 + point.x * place.scaleX, y: place.y0 + point.y * place.scaleY })));
  }

  // ---- the page-side steps of input ----
  async #step(step, fields, untilMs) {
    this.#live();
    const work = () => this.#dom.call(this.#frame, KIT.inputStep, { handle: this.#id, step, ...fields }, { untilMs, bound: this.#world });
    const answer = await (step === 'fill' || step === 'selectOptions'
      ? dispatchRecipeInput(work, result => !result?.error && (step === 'fill' ? result?.value === 'done' : Array.isArray(result?.value))) : work());
    if (answer?.error) throw pageError(answer.error);
    return answer?.value;
  }

  // Playwright v1.63.0 crPage.scrollRectIntoViewIfNeeded.
  async #scrollRect(untilMs, rect = undefined) {
    // WINDOWGROW B1b: the channel may grow the window first, for an element of the page's own document (its view is
    // the page's), so the protocol's bring-into-view finds it shown. No channel hook, or the mode off: nothing asked.
    if (rect === undefined && IsolatedDom.driverOf(this.#frame) === this.#dom.mainDriverFrame()) {
      const growing = this.#dom.beforeReveal(this, untilMs);
      if (growing) await growing;
    }
    try {
      await this.#dom.domCommand(this, 'DOM.scrollIntoViewIfNeeded', rect ? { rect } : {}, untilMs);
      return 'done';
    } catch (error) {
      const why = String(error?.message ?? error);
      if (/does not have a layout object/iu.test(why)) return 'error:notvisible';
      if (error?.code === 'isolated_dom_not_attached' || /node is detached/iu.test(why)) return 'error:notconnected';
      throw error;
    }
  }

  // Playwright v1.63.0 dom.ts _clickablePoint: the middle of the first
  // content quad inside the view.
  async #clickablePoint(untilMs) {
    const [quads, metrics] = await Promise.all([this.#quadsInPage(untilMs), this.#dom.viewport(untilMs)]);
    if (quads === 'error:notconnected') return quads;
    if (!quads || !quads.length) return 'error:notvisible';
    const width = metrics?.width ?? Infinity;
    const height = metrics?.height ?? Infinity;
    const filtered = quads.map(quad => quad.map(point => ({ x: Math.min(Math.max(point.x, 0), width), y: Math.min(Math.max(point.y, 0), height) })))
      .filter(quad => quadArea(quad) > 0.99);
    if (!filtered.length) return 'error:notinviewport';
    return { point: quadMiddle(filtered[0]), box: quadToRect(filtered[0]) };
  }

  // Playwright v1.63.0 dom.ts _offsetPoint.
  async #offsetPoint(offset, untilMs) {
    const [box, border] = await Promise.all([this.boundingBox({ timeout: Math.max(1, untilMs - Date.now()) }),
      this.evaluate(node => {
        if (node.nodeType !== 1 || !node.ownerDocument || !node.ownerDocument.defaultView) return { left: 0, top: 0 };
        const style = node.ownerDocument.defaultView.getComputedStyle(node);
        return { left: parseInt(style.borderLeftWidth || '', 10), top: parseInt(style.borderTopWidth || '', 10) };
      }).catch(() => null)]);
    if (!box || !border) return 'error:notvisible';
    return { point: { x: box.x + border.left + offset.x, y: box.y + border.top + offset.y }, box };
  }

  // Playwright v1.63.0 dom.ts _checkFrameIsHitTarget: in every document
  // that holds the element's frame, the frame's element is what a point
  // there hits. The point in the element's own document, or why not.
  async #frameHitPoint(point, untilMs) {
    const main = this.#dom.mainDriverFrame();
    const chain = [];
    for (let at = this.#frame[DRIVER]; at && at !== main; at = at.parentFrame?.() ?? null) {
      if (chain.length > 8) return 'error:notconnected';
      chain.push(at);
    }
    if (!chain.length) return { framePoint: point };
    // Each frame's content box in the page's view, carried by its holders.
    // A frame with no place in the view (its holder hidden, nothing of it
    // shown, turned unevenly) takes no click: nothing a person could press.
    const data = [];
    const release = () => { for (const entry of data) entry.ownerHandle.dispose().catch(() => {}); };
    for (const driverFrame of chain) {
      const frame = this.#dom.frame(driverFrame);
      const ownerHandle = await frame.frameElement({ untilMs }).catch(() => null);
      if (!ownerHandle) { release(); return 'error:notconnected'; }
      const place = await this.#dom.placement(driverFrame, untilMs);
      if (!place || !(place.scaleX > 0) || Math.abs(place.scaleX - place.scaleY) > 0.01 * place.scaleX) {
        ownerHandle.dispose().catch(() => {});
        release();
        return 'error:notvisible';
      }
      data.push({ ownerHandle, pointInFrame: { x: (point.x - place.x0) / place.scaleX, y: (point.y - place.y0) / place.scaleY } });
    }
    try {
      // The outermost first: the main document's frame element, then inward.
      for (let index = data.length - 1; index >= 0; index -= 1) {
        const pointInHolder = index === data.length - 1 ? point : data[index + 1].pointInFrame;
        const hit = await data[index].ownerHandle.#step('hitTarget', { point: pointInHolder, behavior: 'none' }, untilMs);
        if (hit !== 'done') return hit === 'error:notconnected' ? 'error:notconnected' : hit;
      }
      return { framePoint: data[0].pointInFrame };
    } finally {
      for (const entry of data) entry.ownerHandle.dispose().catch(() => {});
    }
  }

  // Playwright v1.63.0 dom.ts _retryAction: the step made again, with
  // waits, until it is done or the time is up; its log is the error's.
  async #retry(api, name, timeoutMs, log, attempt, { trial = false } = {}) {
    const untilMs = Date.now() + timeoutMs;
    let retry = 0;
    for (;;) {
      if (retry) {
        log.push(`retrying ${name} action${trial ? ' (trial run)' : ''}`);
        const wait = RETRY_WAITS[Math.min(retry - 1, RETRY_WAITS.length - 1)];
        if (wait) {
          log.push(`  waiting ${wait}ms`);
          await sleep(Math.min(wait, Math.max(0, untilMs - Date.now())));
        }
      } else {
        log.push(`attempting ${name} action${trial ? ' (trial run)' : ''}`);
      }
      if (Date.now() >= untilMs) throw timeoutError(api, timeoutMs, log);
      let result;
      try { result = await attempt(retry, untilMs); }
      catch (cause) {
        // The host channel can end a protocol call before this loop's clock
        // check. Preserve the accumulated action phase without replaying it.
        if (!(cause instanceof IsolatedDomError) || cause.code !== 'isolated_dom_timeout') throw cause;
        const error = timeoutError(api, timeoutMs, [...log, ...callLogOf(cause).filter(line => !log.includes(line))]);
        Object.defineProperty(error, 'cause', { value: cause, configurable: true, writable: true });
        throw error;
      }
      retry += 1;
      if (result === 'error:notvisible') { log.push('  element is not visible'); continue; }
      if (result === 'error:notinviewport') { log.push('  element is outside of the viewport'); continue; }
      if (result === 'error:optionsnotfound') { log.push('  did not find some options'); continue; }
      if (result === 'error:optionnotenabled') { log.push('  option being selected is not enabled'); continue; }
      if (result && typeof result === 'object' && 'hitTargetDescription' in result) { log.push(`  ${result.hitTargetDescription} intercepts pointer events`); continue; }
      if (result && typeof result === 'object' && 'missingState' in result) { log.push(`  element is not ${result.missingState}`); continue; }
      return result;
    }
  }

  // Playwright v1.63.0 dom.ts _retryPointerAction / _performPointerAction.
  async pointerAction(api, name, waitForEnabled, perform, options = {}, log = []) {
    this.#live();
    const timeoutMs = timeoutOf(options, this.#dom.defaultTimeoutMs);
    const { force = false, position = null, trial = false } = options;
    const result = await this.#retry(api, name, timeoutMs, log, async (retry, untilMs) => {
      const scrollWith = SCROLL_OPTIONS[retry % SCROLL_OPTIONS.length];
      const scroll = async () => (scrollWith
        ? this.#step('scrollIntoView', { options: scrollWith }, untilMs).then(() => 'done', error => (/not attached|context was destroyed/iu.test(String(error?.message)) ? 'error:notconnected' : Promise.reject(error)))
        : this.#scrollRect(untilMs, position ? { x: position.x, y: position.y, width: 0, height: 0 } : undefined));
      if (this.#frame[DRIVER] !== this.#dom.mainDriverFrame()) await scroll().catch(() => {});
      if (!force) {
        log.push(`  waiting for element to be ${waitForEnabled ? 'visible, enabled and stable' : 'visible and stable'}`);
        const states = await this.#step('states', { states: waitForEnabled ? ['visible', 'enabled', 'stable'] : ['visible', 'stable'] }, untilMs);
        if (states !== 'ok') return states;
        log.push(`  element is ${waitForEnabled ? 'visible, enabled and stable' : 'visible and stable'}`);
      }
      // What the act is measured by (its region, the navigations it starts)
      // is taken before its point is found: nothing stands between the hit
      // check and the input.
      const waitsAfter = name !== 'hover' && options.noWaitAfter !== true && options.waitAfter !== false;
      if (!trial && name !== 'hover') await this.#dom.noteAct(this);
      const mark = waitsAfter && !trial ? await this.#dom.navigationMark(untilMs) : null;
      log.push('  scrolling into view if needed');
      const scrolled = await scroll();
      if (scrolled !== 'done') return scrolled;
      log.push('  done scrolling');
      const found = position ? await this.#offsetPoint(position, untilMs) : await this.#clickablePoint(untilMs);
      if (typeof found === 'string') return found;
      const point = roundPoint(found.point);
      if (!force) {
        const framed = await this.#frameHitPoint(point, untilMs);
        if (typeof framed === 'string' || (framed && typeof framed === 'object' && 'hitTargetDescription' in framed)) return framed;
        if (framed.framePoint) {
          const hit = await this.#step('hitTarget', { point: framed.framePoint, behavior: 'button-link' }, untilMs);
          if (hit !== 'done') return hit;
        }
      }
      if (trial) {
        log.push('  trial click has finished');
        return 'done';
      }
      // (Playwright's hit-target interceptor, which checks each event's
      // target as the page receives it, is not installed: it lives in a
      // world APC does not run, the page's listeners' own.)
      const keyboard = this.#dom.keyboard;
      const modifiers = Array.isArray(options.modifiers) ? options.modifiers : [];
      for (const key of modifiers) await keyboard.down(key);
      try {
        if (typeof options.admitInput === 'function' && await options.admitInput() !== true) {
          throw new IsolatedDomError('isolated_dom_admission_refused', 'Admission changed before trusted input');
        }
        log.push(`  performing ${name} action`);
        await perform(point, untilMs);
      } finally {
        for (const key of [...modifiers].reverse()) await keyboard.up(key).catch(() => {});
      }
      log.push(`  ${name} action done`);
      if (mark) {
        log.push('  waiting for scheduled navigations to finish');
        const settled = await this.#dom.navigationSettle(mark, untilMs);
        if (settled === 'timeout') throw timeoutError(api, timeoutMs, log);
        if (settled === 'committed') log.push('  navigations have finished');
      }
      return 'done';
    }, { trial });
    if (result === 'error:notconnected') throw notAttached();
    return result;
  }

  async #captureIsLocal(untilMs) {
    const locality = await this.#dom.evaluate(this.#frame, pointerCaptureLocality, undefined, { receiver: this, untilMs });
    if (locality !== true) return locality === 'capture_scan_unfinished' ? locality : false;
    // Closed roots can capture a pointer without appearing in any document
    // selector. Read their protocol identities and inspect them only in the
    // held node's isolated world; no page listener or prototype is changed.
    const document = await this.#dom.evaluate(this.#frame, node => node.ownerDocument, undefined, { receiver: this, returnHandle: true, untilMs });
    let roots;
    const scan = {};
    try {
      const described = await this.#dom.domCommand(document, 'DOM.describeNode', { depth: -1, pierce: true }, untilMs);
      roots = closedPointerRoots(described.node, scan);
    } finally { await document.dispose().catch(() => {}); }
    if (!roots) return scan.unfinished ? 'capture_scan_unfinished' : false;
    for (const id of roots) {
      const root = await this.#dom.adopt(this.#frame, this.#world, id, untilMs);
      if (!root) return false;
      try {
        const locality = await this.#dom.evaluate(this.#frame, pointerCaptureLocality, this, { receiver: root, untilMs });
        if (locality !== true) return locality === 'capture_scan_unfinished' ? locality : false;
      } finally { await root.dispose().catch(() => {}); }
    }
    return true;
  }

  async click(options = {}) {
    const mouse = this.#dom.mouse;
    await this.pointerAction('elementHandle.click', 'click', true, async (point, untilMs) => {
      if (typeof options.admitInput !== 'function') return mouse.click(point.x, point.y, {
        ...(options.button ? { button: options.button } : {}), ...(Number.isSafeInteger(options.clickCount) ? { clickCount: options.clickCount } : {}),
        ...(Number.isFinite(options.delay) ? { delay: options.delay } : {}), ...(Number.isSafeInteger(options.steps) ? { steps: options.steps } : {}),
      });
      const world = await this.#dom.worldOf(this.#dom.frame(this.#dom.mainDriverFrame()), untilMs);
      let locality;
      try {
        return await admittedPointerClick(mouse, point, async () => {
          const framed = await this.#frameHitPoint(point, untilMs);
          if (!framed?.framePoint) return false;
          if (await this.#step('hitTarget', { point: framed.framePoint, behavior: 'none' }, untilMs) !== 'done') return false;
          locality = await this.#captureIsLocal(untilMs);
          if (locality !== true) return false;
          return options.admitInput(framed.framePoint);
        }, params => world.session.send('Input.dispatchMouseEvent', params), options);
      } catch (error) {
        // Metadata only: preserve the refusal, message and cancellation path.
        if (locality === 'capture_scan_unfinished' && error?.code === 'isolated_dom_admission_refused'
          && /^Guarded pointer input stopped: Admission changed after pointer (movement|press)$/u.test(error.message)) {
          error.reason = 'capture_scan_unfinished';
        }
        throw error;
      }
    }, options);
  }
  // Host-side admission stays private and runs only after pointer preparation.
  async clickWithAdmission(admitInput, options = {}) {
    return this.click({ ...options, admitInput });
  }
  async dblclick(options = {}) {
    const mouse = this.#dom.mouse;
    await this.pointerAction('elementHandle.dblclick', 'dblclick', true, point => mouse.dblclick(point.x, point.y, {
      ...(options.button ? { button: options.button } : {}), ...(Number.isFinite(options.delay) ? { delay: options.delay } : {}),
    }), options);
  }
  async hover(options = {}) {
    const mouse = this.#dom.mouse;
    let rested = null;
    await this.pointerAction('elementHandle.hover', 'hover', false, async point => {
      await mouse.move(point.x, point.y, Number.isSafeInteger(options.steps) ? { steps: options.steps } : undefined);
      rested = point;
    }, options);
    return rested;
  }

  // Playwright v1.63.0 dom.ts _setChecked.
  async setChecked(state, options = {}) {
    const read = async () => {
      const checked = await this.#read('state', 'checked').catch(error => {
        if (/not attached/iu.test(String(error?.message))) throw notAttached();
        throw error;
      });
      const radio = await this.evaluate(node => node.nodeName === 'INPUT' && node.type === 'radio').catch(() => false);
      return { matches: checked === true, isRadio: radio };
    };
    const before = await read();
    if (before.matches === state) return;
    if (!state && before.isRadio) throw new IsolatedDomError('isolated_dom_refused', 'Cannot uncheck radio button. Radio buttons can only be unchecked by selecting another radio button in the same group.');
    await this.click(options);
    if (options.trial) return;
    const after = await read();
    if (after.matches !== state) throw new IsolatedDomError('isolated_dom_refused', 'Clicking the checkbox did not change its state');
  }
  check(options = {}) { return this.setChecked(true, options); }
  uncheck(options = {}) { return this.setChecked(false, options); }

  // Playwright v1.63.0 dom.ts _fill.
  async fill(value, options = {}) {
    this.#live();
    const timeoutMs = timeoutOf(options, this.#dom.defaultTimeoutMs);
    const log = [`fill("${value}")`];
    const result = await this.#retry('elementHandle.fill', 'fill', timeoutMs, log, async (retry, untilMs) => {
      if (!options.force) {
        log.push('  waiting for element to be visible, enabled and editable');
        const states = await this.#step('states', { states: ['visible', 'enabled', 'editable'] }, untilMs);
        if (states !== 'ok') return states;
      }
      await this.#dom.noteAct(this);
      const filled = await this.#step('fill', { value }, untilMs);
      // The fill step sets the value in the page and fires its input events: input the devices did not dispatch.
      if (filled !== 'needsinput') { if (filled === 'done') noteInputDispatched(); return filled; }
      if (value) { await requireKeyTarget(this); await this.#dom.keyboard.insertText(value); }
      else if (await this.evaluate(node => `${node.value ?? (node.isContentEditable ? node.innerText : node.textContent) ?? ''}`) !== '') {
        // Deleting an already empty token box removes a committed sibling.
        await requireKeyTarget(this);
        await this.#dom.keyboard.press('Delete');
      }
      return 'done';
    });
    if (result === 'error:notconnected') throw notAttached();
  }

  async focus() {
    const result = await this.#step('focus', { resetSelection: false }, this.#until(null));
    if (result === 'error:notconnected') throw notAttached();
  }
  async blur() {
    const result = await this.#step('blur', {}, this.#until(null));
    if (result === 'error:notconnected') throw notAttached();
  }
  // Playwright v1.63.0 dom.ts _type: focus (the selection reset when it was
  // not focused), then the keys.
  async type(text, options = {}) {
    await this.#dom.noteAct(this);
    // DEADEND23B L2 dispatch: an optional fill guard rides the existing focus read.
    const guard = options[Symbol.for('apc.deadend23b.key-guard')];
    // DEADEND23B L2 dispatch end.
    // The focus check is sent right behind the focus step (same session, in
    // order): it reads the focus the step left, without a round trip of its own.
    const [focused, onTarget] = await Promise.all([this.#step('focus', { resetSelection: true }, this.#until(options)),
      this.evaluate(guard?.read ?? keyTargetOnTarget, guard?.argument).catch(() => null)]);
    if (focused === 'error:notconnected') throw notAttached();
    let first = true;
    for (const character of text) {
      await requireKeyTarget(this, first ? (guard ? onTarget?.onTarget : onTarget) : null);
      // DEADEND23B L2 dispatch guard: no trusted key after a denied current read.
      if (first && guard && onTarget?.allow !== true) return { skipped: true, token: onTarget?.token ?? null };
      // DEADEND23B L2 dispatch guard end.
      first = false;
      await this.#dom.keyboard.type(character, Number.isFinite(options.delay) ? { delay: options.delay } : undefined);
    }
  }
  pressSequentially(text, options = {}) { return this.type(text, options); }
  // type and press confirm the deep focus after their own focus step.
  get [KEY_TARGET_CHECKED]() { return true; }
  // ACTUATE30: the surface has already focused this exact handle. Finish
  // observation/navigation preparation before its final joint admission read.
  // The returned one-shot sender invokes the trusted device synchronously;
  // neither focus, a DOM read nor navigation preparation follows admission.
  async preparePress(key, options = {}) {
    this.#live();
    const timeoutMs = timeoutOf(options, this.#dom.defaultTimeoutMs);
    const untilMs = Math.min(Date.now() + timeoutMs, options.deadlineAtMs ?? Infinity);
    const ended = () => this.disposed || options.signal?.aborted || Date.now() >= untilMs;
    if (ended()) return null;
    await this.#dom.noteAct(this);
    if (ended()) return null;
    const mark = options.noWaitAfter === true ? null : await this.#dom.navigationMark(untilMs);
    if (ended()) return null;
    const { prepareKeyboardInput } = await import('./browser-prepared-keyboard.mjs');
    if (ended()) return null;
    const send = await prepareKeyboardInput(IsolatedDom.driverOf(this.#dom.page()), key,
      { ended, signal: options.signal, delay: options.delay, dispatched: noteInputDispatched });
    if (!send || ended()) return null;
    let sent = false;
    return {
      press: () => {
        if (sent || ended()) throw new IsolatedDomError('isolated_dom_refused', 'Prepared keyboard input is no longer available');
        sent = true;
        return dispatchRecipeInput(send);
      },
      settle: async () => {
        if (sent && mark && await this.#dom.navigationSettle(mark, untilMs) === 'timeout')
          throw timeoutError('preparePress', timeoutMs, ['waiting for scheduled navigations to finish']);
      },
    };
  }
  // ACTUATE30 prepared press end.
  // Playwright v1.63.0 dom.ts _press (the wait for navigations it started is
  // not made: the caller's settle waits are).
  async press(key, options = {}) {
    const timeoutMs = timeoutOf(options, this.#dom.defaultTimeoutMs);
    const untilMs = Date.now() + timeoutMs;
    await this.#dom.noteAct(this);
    const mark = options.noWaitAfter === true ? null : await this.#dom.navigationMark(untilMs);
    // DEADEND23B L2 deletion: the same-field value gate shares this focus read.
    const guard = options[Symbol.for('apc.deadend23b.key-guard')];
    // DEADEND23B L2 deletion end.
    const [focused, onTarget] = await Promise.all([this.#step('focus', { resetSelection: true }, untilMs),
      this.evaluate(guard?.read ?? keyTargetOnTarget, guard?.argument).catch(() => null)]);
    if (focused === 'error:notconnected') throw notAttached();
    await requireKeyTarget(this, guard ? onTarget?.onTarget : onTarget);
    // DEADEND23B L2 deletion guard: a changed value never hears Backspace.
    if (guard && onTarget?.allow !== true) return { skipped: true, token: onTarget?.token ?? null };
    // DEADEND23B L2 deletion guard end.
    await this.#dom.keyboard.press(key, Number.isFinite(options.delay) ? { delay: options.delay } : undefined);
    if (mark && await this.#dom.navigationSettle(mark, untilMs) === 'timeout') {
      throw timeoutError('elementHandle.press', timeoutMs, [`elementHandle.press("${key}")`, 'waiting for scheduled navigations to finish']);
    }
  }
  async selectText(options = {}) {
    this.#live();
    const timeoutMs = timeoutOf(options, this.#dom.defaultTimeoutMs);
    const log = [];
    const result = await this.#retry('elementHandle.selectText', 'selectText', timeoutMs, log, async (retry, untilMs) => {
      if (!options.force) {
        log.push('  waiting for element to be visible');
        const states = await this.#step('states', { states: ['visible'] }, untilMs);
        if (states !== 'ok') return states;
      }
      return this.#step('selectText', {}, untilMs);
    });
    if (result === 'error:notconnected') throw notAttached();
  }
  // Playwright v1.63.0 dom.ts _selectOption (client convertSelectOptionValues).
  async selectOption(values, options = {}) {
    this.#live();
    const list = values === null || values === undefined ? [] : Array.isArray(values) ? values : [values];
    const wanted = list.map(value => {
      if (value instanceof IsolatedHandle) {
        if (value.world !== this.#world) throw new IsolatedDomError('isolated_dom_input_invalid', 'an option handle of another document');
        return { h: value.id };
      }
      if (typeof value === 'string') return { valueOrLabel: value };
      const option = {};
      for (const key of ['value', 'label', 'index', 'valueOrLabel']) if (value?.[key] !== undefined) option[key] = value[key];
      return option;
    });
    const timeoutMs = timeoutOf(options, this.#dom.defaultTimeoutMs);
    const log = [];
    let chosen = [];
    const result = await this.#retry('elementHandle.selectOption', 'select option', timeoutMs, log, async (retry, untilMs) => {
      if (!options.force) {
        log.push('  waiting for element to be visible and enabled');
        const states = await this.#step('states', { states: ['visible', 'enabled'] }, untilMs);
        if (states !== 'ok') return states;
      }
      await this.#dom.noteAct(this);
      const selected = await this.#step('selectOptions', { options: wanted }, untilMs);
      if (Array.isArray(selected)) {
        log.push('  selected specified option(s)');
        chosen = selected;
        noteInputDispatched();
        return 'done';
      }
      return selected;
    });
    if (result === 'error:notconnected') throw notAttached();
    return chosen;
  }
  // Playwright v1.63.0 dom.ts _waitAndScrollIntoViewIfNeeded (not waiting
  // for visible).
  async scrollIntoViewIfNeeded(options = {}) {
    this.#live();
    const timeoutMs = timeoutOf(options, this.#dom.defaultTimeoutMs);
    const log = [];
    // (APC, 15 Oct 2026.) An element an endless animation keeps moving never
    // rests, so waiting for that would spend the whole timeout; it is scrolled
    // where it is now (src/pure/press-reach.mjs, motion). Any other element
    // waits for rest as the driver's does.
    const facts = await this.#dom.evaluate(this.#frame, motionFactsInPage, undefined,
      { receiver: this, untilMs: Date.now() + Math.min(300, timeoutMs) }).catch(() => null);
    const endless = pressReach({ op: 'motion', animations: Array.isArray(facts?.animations) ? facts.animations : [] }).endless === true;
    const result = await this.#retry('elementHandle.scrollIntoViewIfNeeded', 'scroll into view', timeoutMs, log, async (retry, untilMs) => {
      if (!endless) {
        log.push('  waiting for element to be stable');
        const states = await this.#step('states', { states: ['stable'] }, untilMs);
        if (states !== 'ok') return states;
      }
      return this.#scrollRect(untilMs);
    });
    if (result === 'error:notconnected') throw notAttached();
    if (result === 'error:notvisible') throw new IsolatedDomError('isolated_dom_not_visible', 'Element is not visible');
  }
  // A local file control takes paths through the protocol, as Playwright
  // does for a local browser (DOM.setFileInputFiles).
  // Files given as bytes ({ name, mimeType, buffer }: the credential broker's
  // personal documents, H9) are set as Playwright's injected script sets
  // them (injectedScript.setInputFiles): File objects made in this world from
  // the bytes, set through a DataTransfer, then input and change. Paths and
  // bytes are not mixed in one call.
  async setInputFiles(files) {
    const list = Array.isArray(files) ? files : [files];
    const payloads = list.every(file => file && typeof file === 'object' && typeof file.name === 'string'
      && (Buffer.isBuffer(file.buffer) || file.buffer instanceof Uint8Array));
    const paths = list.map(file => (typeof file === 'string' ? file : null));
    if (!payloads && paths.some(path => path === null)) throw new IsolatedDomError('isolated_dom_unsupported', 'only file paths or file bytes are taken');
    const target = await this.#step('retarget', { behavior: 'follow-label' }, this.#until(null));
    const handle = target?.h ? new IsolatedHandle(this.#dom, this.#frame, this.#world, target.h, { element: true, preview: target.preview }) : this;
    try {
      if (!payloads) await this.#dom.domCommand(handle, 'DOM.setFileInputFiles', { files: paths }, this.#until(null));
      else {
        const said = await handle.evaluate(SET_INPUT_FILE_BYTES, list.map(file => ({ name: file.name,
          mimeType: typeof file.mimeType === 'string' ? file.mimeType : '',
          buffer: Buffer.from(file.buffer.buffer, file.buffer.byteOffset, file.buffer.byteLength).toString('base64') })));
        if (typeof said === 'string') throw new IsolatedDomError('isolated_dom_input_invalid', said);
      }
    } finally {
      if (handle !== this) handle.dispose().catch(() => {});
    }
  }
  async waitForElementState(state, options = {}) {
    const timeoutMs = timeoutOf(options, this.#dom.defaultTimeoutMs);
    const result = await this.#retry('elementHandle.waitForElementState', `wait for ${state}`, timeoutMs, [], async (retry, untilMs) => {
      const states = await this.#step('states', { states: [state] }, untilMs);
      return states === 'ok' ? 'done' : states;
    });
    if (result === 'error:notconnected') throw notAttached();
  }
}

// ---------------------------------------------------------------------------
// Locators: the driver's own locator (built by the driver, so its selector
// is the driver's own text) read and acted on here.

export class IsolatedLocator {
  #frame;
  #driver;
  #dom;
  #actions;

  constructor(dom, frame, driverLocator, { actions = 'trusted' } = {}) {
    if (typeof driverLocator?._selector !== 'string') {
      throw new IsolatedDomError('isolated_dom_unavailable', 'the driver\'s locator does not say its selector');
    }
    this.#dom = dom;
    this.#frame = frame;
    this.#driver = driverLocator;
    this.#actions = actions;
  }

  get [DRIVER]() { return this.#driver; }
  get selector() { return this.#driver._selector; }
  get actions() { return this.#actions; }
  page() { return this.#frame.page(); }
  toString() { return `IsolatedLocator@${this.selector}`; }
  // The same locator, acting through the driver (a registered control whose
  // later acts are the driver's), or through trusted input.
  withActions(actions) { return new IsolatedLocator(this.#dom, this.#frame, this.#driver, { actions }); }

  #wrap(driverLocator) { return new IsolatedLocator(this.#dom, this.#frame, driverLocator, { actions: this.#actions }); }
  locator(selectorOrLocator, options) {
    return this.#wrap(this.#driver.locator(IsolatedDom.driverOf(selectorOrLocator), IsolatedLocator.driverOptions(options)));
  }
  nth(index) { return this.#wrap(this.#driver.nth(index)); }
  first() { return this.#wrap(this.#driver.first()); }
  last() { return this.#wrap(this.#driver.last()); }
  filter(options) { return this.#wrap(this.#driver.filter(IsolatedLocator.driverOptions(options))); }
  and(locator) { return this.#wrap(this.#driver.and(IsolatedDom.driverOf(locator))); }
  or(locator) { return this.#wrap(this.#driver.or(IsolatedDom.driverOf(locator))); }
  static driverOptions(options) {
    if (!options || typeof options !== 'object') return options;
    const out = { ...options };
    for (const key of ['has', 'hasNot']) if (out[key]) out[key] = IsolatedDom.driverOf(out[key]);
    return out;
  }

  // ---- resolution ----
  async #kitRead(op, fields, untilMs) {
    const frame = this.#frame;
    const used = {};
    const answer = await this.#dom.call(frame, KIT.locatorRead, { selector: this.selector, op, ...fields }, { untilMs, used });
    if (answer?.error) throw pageError(answer.error);
    // (The world it was read in: a handle it names belongs there.)
    return { ...answer, world: used.world };
  }
  async #refreshClosed(untilMs, found) {
    await this.#dom.refreshClosedRoots(this.#frame, untilMs, { found }).catch(() => {});
  }
  // What the selector names now, once (closed roots first seen for a
  // driver that sees them).
  async #once(op, fields, untilMs) {
    await this.#refreshClosed(untilMs, true);
    let answer = await this.#kitRead(op, fields, untilMs);
    if (answer?.missing || (op === 'count' && answer?.value === 0)) {
      await this.#refreshClosed(untilMs, false);
      answer = await this.#kitRead(op, fields, untilMs);
    }
    return answer;
  }
  // A read that waits for its element as the driver's does (attached, the
  // page's default time), strict.
  async #waited(api, op, arg, options) {
    const timeoutMs = timeoutOf(options, this.#dom.defaultTimeoutMs);
    const untilMs = Date.now() + timeoutMs;
    for (let retry = 0; ; retry += 1) {
      const answer = await this.#once(op, { arg, strict: true }, untilMs);
      if (!answer?.missing) return answer.value;
      const wait = LOCATOR_WAITS[Math.min(retry, LOCATOR_WAITS.length - 1)];
      if (Date.now() + wait >= untilMs) throw timeoutError(api, timeoutMs, [`waiting for locator('${this.selector}')`]);
      await sleep(Math.max(wait, 1));
    }
  }
  async count() {
    const answer = await this.#once('count', {}, Date.now() + CALL_CEILING_MS);
    return answer.value;
  }
  getAttribute(name, options) { return this.#waited('locator.getAttribute', 'getAttribute', name, options); }
  textContent(options) { return this.#waited('locator.textContent', 'textContent', undefined, options); }
  innerText(options) { return this.#waited('locator.innerText', 'innerText', undefined, options); }
  innerHTML(options) { return this.#waited('locator.innerHTML', 'innerHTML', undefined, options); }
  inputValue(options) { return this.#waited('locator.inputValue', 'inputValue', undefined, options); }
  isEnabled(options) { return this.#waited('locator.isEnabled', 'state', 'enabled', options); }
  isDisabled(options) { return this.#waited('locator.isDisabled', 'state', 'disabled', options); }
  isEditable(options) { return this.#waited('locator.isEditable', 'state', 'editable', options); }
  isChecked(options) { return this.#waited('locator.isChecked', 'state', 'checked', options); }
  ariaSnapshot(options) { return this.#waited('locator.ariaSnapshot', 'ariaSnapshot', undefined, options); }
  // Playwright: isVisible neither waits nor fails on a missing element.
  async isVisible() {
    const answer = await this.#once('state', { arg: 'visible', strict: true }, Date.now() + CALL_CEILING_MS);
    return answer?.missing ? false : answer.value === true;
  }
  async isHidden() { return !(await this.isVisible()); }
  async allInnerTexts() { return this.evaluateAll(elements => elements.map(element => element.innerText)); }
  async allTextContents() { return this.evaluateAll(elements => elements.map(element => element.textContent || '')); }
  async all() {
    const count = await this.count();
    return Array.from({ length: count }, (_, index) => this.nth(index));
  }

  // The element the selector names, as a handle (waits for it, strict). A
  // locator that acts through the driver hands out the driver's own handles
  // (what its acts, and the broker's, are made on).
  async elementHandle(options) {
    if (this.#actions === 'driver') return recipeInputView(await this.#driver.elementHandle(options));
    return this.#isolatedHandle(options);
  }
  // The same, always in APC's world (what the layer's own reads use).
  async #isolatedHandle(options) {
    const timeoutMs = timeoutOf(options, this.#dom.defaultTimeoutMs);
    const untilMs = Date.now() + timeoutMs;
    for (let retry = 0; ; retry += 1) {
      const answer = await this.#once('handle', { strict: true }, untilMs);
      if (!answer?.missing) return new IsolatedHandle(this.#dom, this.#frame, answer.world, answer.value.h, answer.value);
      const wait = LOCATOR_WAITS[Math.min(retry, LOCATOR_WAITS.length - 1)];
      if (Date.now() + wait >= untilMs) throw timeoutError('locator.elementHandle', timeoutMs, [`waiting for locator('${this.selector}')`]);
      await sleep(Math.max(wait, 1));
    }
  }
  async elementHandles() {
    if (this.#actions === 'driver') return recipeInputView(await this.#driver.elementHandles());
    const untilMs = Date.now() + CALL_CEILING_MS;
    const answer = await this.#once('all', {}, untilMs);
    return (answer.value ?? []).map(entry => new IsolatedHandle(this.#dom, this.#frame, answer.world, entry.h, entry));
  }
  // Playwright: the one element (waited for, strict), given to the function.
  async #evaluateOne(api, fn, arg, options, returnHandle) {
    const timeoutMs = timeoutOf(options, this.#dom.defaultTimeoutMs);
    const untilMs = Date.now() + timeoutMs;
    await this.#refreshClosed(untilMs, true);
    for (let retry = 0; ; retry += 1) {
      const value = await this.#dom.evaluate(this.#frame, fn, arg, { untilMs: Date.now() + CALL_CEILING_MS, selector: this.selector, returnHandle });
      if (value !== MISSING) return value;
      if (retry === 0) await this.#refreshClosed(untilMs, false);
      const wait = LOCATOR_WAITS[Math.min(retry, LOCATOR_WAITS.length - 1)];
      if (Date.now() + wait >= untilMs) throw timeoutError(api, timeoutMs, [`waiting for locator('${this.selector}')`]);
      await sleep(Math.max(wait, 1));
    }
  }
  // (A driver-acting locator given the driver's own handles to compare with
  // — dispatch's pinned control — evaluates where those live, as before.)
  evaluate(fn, arg, options) {
    if (this.#actions === 'driver' && holdsDriverHandle(arg)) return this.#driver.evaluate(fn, arg, options);
    return this.#evaluateOne('locator.evaluate', fn, arg, options, false);
  }
  evaluateHandle(fn, arg, options) {
    if (this.#actions === 'driver' && holdsDriverHandle(arg)) return this.#driver.evaluateHandle(fn, arg, options);
    return this.#evaluateOne('locator.evaluateHandle', fn, arg, options, true);
  }
  // Playwright: every match now (no waiting), the function given them all.
  async evaluateAll(fn, arg) {
    if (this.#actions === 'driver' && holdsDriverHandle(arg)) return this.#driver.evaluateAll(fn, arg);
    const untilMs = Date.now() + CALL_CEILING_MS;
    await this.#refreshClosed(untilMs, true);
    return this.#dom.evaluate(this.#frame, fn, arg, { untilMs, selector: this.selector, all: true });
  }
  // Atomically retain a semantic scan and its actual nodes in the isolated
  // world. Reading metadata must not discard identity and later query nth().
  async evaluateAllHandle(fn, arg) {
    const untilMs = Date.now() + CALL_CEILING_MS;
    await this.#refreshClosed(untilMs, true);
    return this.#dom.evaluate(this.#frame, fn, arg, { untilMs, selector: this.selector, all: true, returnHandle: true });
  }
  async boundingBox(options) {
    const handle = await this.#isolatedHandle(options).catch(error => {
      if (/Timeout/u.test(String(error?.message))) return null;
      throw error;
    });
    if (!handle) throw timeoutError('locator.boundingBox', timeoutOf(options, this.#dom.defaultTimeoutMs), [`waiting for locator('${this.selector}')`]);
    try { return await handle.boundingBox(options); } finally { handle.dispose().catch(() => {}); }
  }
  async waitFor(options = {}) {
    const state = options.state ?? 'visible';
    const timeoutMs = timeoutOf(options, this.#dom.defaultTimeoutMs);
    const untilMs = Date.now() + timeoutMs;
    for (let retry = 0; ; retry += 1) {
      const probe = await this.#once('probe', {}, untilMs);
      const count = probe?.value?.count ?? 0;
      let met;
      if (state === 'attached') met = count > 0;
      else if (state === 'detached') met = count === 0;
      else {
        const visible = count > 0 ? await this.#once('state', { arg: 'visible', strict: false }, untilMs).then(a => a?.value === true).catch(() => false) : false;
        met = state === 'visible' ? visible : !visible;
      }
      if (met) return;
      const wait = LOCATOR_WAITS[Math.min(retry, LOCATOR_WAITS.length - 1)];
      if (Date.now() + wait >= untilMs) throw timeoutError('locator.waitFor', timeoutMs, [`waiting for locator('${this.selector}') to be ${state}`]);
      await sleep(Math.max(wait, 1));
    }
  }

  // ---- acts ----
  // Playwright v1.63.0 frames.ts _retryWithProgressIfNotConnected: the
  // selector resolved again while its element is replaced, the act made on
  // the one it names now; its log says what it resolved to.
  async #act(api, options, work) {
    const timeoutMs = timeoutOf(options, this.#dom.defaultTimeoutMs);
    const untilMs = Date.now() + timeoutMs;
    const log = [`waiting for locator('${this.selector}')`];
    for (let retry = 0; ; retry += 1) {
      if (Date.now() >= untilMs) throw timeoutError(api, timeoutMs, log);
      const answer = await this.#once('handle', { strict: true }, untilMs).catch(error => {
        if (/strict mode violation/iu.test(String(error?.message))) throw new IsolatedDomError('isolated_dom_strict', `${api}: Error: ${error.message}`);
        throw error;
      });
      if (answer?.missing) {
        const wait = LOCATOR_WAITS[Math.min(retry, LOCATOR_WAITS.length - 1)];
        if (Date.now() + wait >= untilMs) throw timeoutError(api, timeoutMs, log);
        await sleep(Math.max(wait, 1));
        continue;
      }
      log.push(`  locator resolved to ${answer.preview ?? answer.value.preview ?? ''}`);
      const handle = new IsolatedHandle(this.#dom, this.#frame, answer.world, answer.value.h, answer.value);
      try {
        return await work(handle, { ...options, timeout: Math.max(1, untilMs - Date.now()) }, log);
      } catch (error) {
        if (error?.code === 'isolated_dom_not_attached' && Date.now() < untilMs) {
          log.push('element was detached from the DOM, retrying');
          continue;
        }
        // (The act's own steps kept: what intercepted it, what it waited for.)
        if (error?.code === 'isolated_dom_timeout') throw timeoutError(api, timeoutMs, [...log, ...callLogOf(error).filter(line => !log.includes(line))]);
        throw error;
      } finally {
        handle.dispose().catch(() => {});
      }
    }
  }
  #driverAct(name, args) {
    const work = () => this.#driver[name](...args);
    return args.some(arg => arg?.trial === true) ? work() : dispatchRecipeInput(work);
  }
  click(options = {}) {
    if (this.#actions === 'driver') return this.#driverAct('click', [options]);
    const mouse = this.#dom.mouse;
    return this.#act('locator.click', options, (handle, given, log) => handle.pointerAction('locator.click', 'click', true, point => mouse.click(point.x, point.y, {
      ...(options.button ? { button: options.button } : {}), ...(Number.isSafeInteger(options.clickCount) ? { clickCount: options.clickCount } : {}),
      ...(Number.isFinite(options.delay) ? { delay: options.delay } : {}), ...(Number.isSafeInteger(options.steps) ? { steps: options.steps } : {}),
    }), given, log));
  }
  dblclick(options = {}) {
    if (this.#actions === 'driver') return this.#driverAct('dblclick', [options]);
    return this.#act('locator.dblclick', options, (handle, given) => handle.dblclick(given));
  }
  hover(options = {}) {
    if (this.#actions === 'driver') return this.#driverAct('hover', [options]);
    return this.#act('locator.hover', options, (handle, given) => handle.hover(given));
  }
  fill(value, options = {}) {
    if (this.#actions === 'driver') return this.#driverAct('fill', [value, options]);
    return this.#act('locator.fill', options, (handle, given) => handle.fill(value, given));
  }
  type(text, options = {}) {
    if (this.#actions === 'driver') return this.#driverAct('type', [text, options]);
    return this.#act('locator.type', options, (handle, given) => handle.type(text, given));
  }
  pressSequentially(text, options = {}) {
    if (this.#actions === 'driver') return this.#driverAct('pressSequentially', [text, options]);
    return this.#act('locator.pressSequentially', options, (handle, given) => handle.type(text, given));
  }
  press(key, options = {}) {
    if (this.#actions === 'driver') return this.#driverAct('press', [key, options]);
    return this.#act('locator.press', options, (handle, given) => handle.press(key, given));
  }
  focus(options = {}) {
    if (this.#actions === 'driver') return this.#driverAct('focus', [options]);
    return this.#act('locator.focus', options, handle => handle.focus());
  }
  blur(options = {}) {
    if (this.#actions === 'driver') return this.#driverAct('blur', [options]);
    return this.#act('locator.blur', options, handle => handle.blur());
  }
  check(options = {}) {
    if (this.#actions === 'driver') return this.#driverAct('check', [options]);
    return this.#act('locator.check', options, (handle, given) => handle.setChecked(true, given));
  }
  uncheck(options = {}) {
    if (this.#actions === 'driver') return this.#driverAct('uncheck', [options]);
    return this.#act('locator.uncheck', options, (handle, given) => handle.setChecked(false, given));
  }
  setChecked(state, options = {}) {
    if (this.#actions === 'driver') return this.#driverAct('setChecked', [state, options]);
    return this.#act('locator.setChecked', options, (handle, given) => handle.setChecked(state, given));
  }
  selectOption(values, options = {}) {
    if (this.#actions === 'driver') return this.#driverAct('selectOption', [values, options]);
    return this.#act('locator.selectOption', options, (handle, given) => handle.selectOption(values, given));
  }
  selectText(options = {}) {
    if (this.#actions === 'driver') return this.#driverAct('selectText', [options]);
    return this.#act('locator.selectText', options, (handle, given) => handle.selectText(given));
  }
  scrollIntoViewIfNeeded(options = {}) {
    if (this.#actions === 'driver') return this.#driverAct('scrollIntoViewIfNeeded', [options]);
    return this.#act('locator.scrollIntoViewIfNeeded', options, (handle, given) => handle.scrollIntoViewIfNeeded(given));
  }
  setInputFiles(files, options = {}) {
    if (this.#actions === 'driver') return this.#driverAct('setInputFiles', [files, options]);
    return this.#act('locator.setInputFiles', options, handle => handle.setInputFiles(files));
  }
}

// ---------------------------------------------------------------------------
// Frames and the page.

export class IsolatedFrame {
  #dom;
  #driver;

  constructor(dom, driverFrame) {
    this.#dom = dom;
    this.#driver = driverFrame;
  }

  get [DRIVER]() { return this.#driver; }
  url() { return this.#driver.url(); }
  name() { return this.#driver.name(); }
  isDetached() { return this.#driver.isDetached(); }
  parentFrame() { return this.#dom.frame(this.#driver.parentFrame()); }
  childFrames() { return this.#driver.childFrames().map(frame => this.#dom.frame(frame)); }
  page() { return this.#dom.page(this.#driver.page()); }
  waitForLoadState(...args) { return this.#driver.waitForLoadState(...args); }
  waitForTimeout(ms) { return sleep(ms); }
  goto(...args) { return this.#driver.goto(...args); }
  waitForURL(...args) { return this.#driver.waitForURL(...args); }

  evaluate(fn, arg) { return this.#dom.evaluate(this, fn, arg); }
  evaluateHandle(fn, arg) { return this.#dom.evaluate(this, fn, arg, { returnHandle: true }); }
  title() { return this.evaluate(() => document.title); }
  content() {
    return this.evaluate(() => {
      let retVal = '';
      if (document.doctype) retVal = new XMLSerializer().serializeToString(document.doctype);
      if (document.documentElement) retVal += document.documentElement.outerHTML;
      return retVal;
    });
  }

  locator(selector, options) {
    return new IsolatedLocator(this.#dom, this, this.#driver.locator(IsolatedDom.driverOf(selector), IsolatedLocator.driverOptions(options)));
  }
  async $(selector) {
    const handles = await this.locator(selector).elementHandles();
    for (const handle of handles.slice(1)) handle.dispose().catch(() => {});
    return handles[0] ?? null;
  }
  $$(selector) { return this.locator(selector).elementHandles(); }
  async $eval(selector, fn, arg) {
    const handle = await this.$(selector);
    if (!handle) throw new IsolatedDomError('isolated_dom_not_found', `Failed to find element matching selector "${selector}"`);
    try { return await handle.evaluate(fn, arg); } finally { handle.dispose().catch(() => {}); }
  }
  $$eval(selector, fn, arg) { return this.locator(selector).evaluateAll(fn, arg); }
  async waitForSelector(selector, options = {}) {
    await this.locator(selector).waitFor({ state: options.state ?? 'visible', timeout: options.timeout });
    if (options.state === 'detached' || options.state === 'hidden') return null;
    return this.locator(selector).first().elementHandle({ timeout: options.timeout });
  }

  // The element that holds this frame, in its parent's world (the protocol
  // finds it: DOM.getFrameOwner, resolved there) — never the page's world.
  async frameElement(options = {}) {
    const untilMs = Number.isFinite(options.untilMs) ? options.untilMs : Date.now() + timeoutOf(options, 5_000);
    const parent = this.parentFrame();
    if (!parent) throw new IsolatedDomError('isolated_dom_input_invalid', 'Frame has no parent');
    const owner = await this.#dom.owner(this, untilMs);
    if (!owner || !Number.isSafeInteger(owner.backendNodeId)) throw new IsolatedDomError('isolated_dom_not_attached', 'Frame was detached');
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const world = await this.#dom.worldOf(parent, untilMs);
      try {
        const handle = await this.#dom.adopt(parent, world, owner.backendNodeId, untilMs);
        if (!handle) throw new IsolatedDomError('isolated_dom_not_attached', 'Frame was detached');
        return handle;
      } catch (error) {
        // (A parent's world gone since it was made: once more in a new one.)
        if (error?.code !== 'isolated_dom_context_destroyed' || attempt > 0) throw error;
        this.#dom.forgetWorld(parent, world);
      }
    }
    throw new IsolatedDomError('isolated_dom_not_attached', 'Frame was detached');
  }

  // Page-level shorthands, by locator.
  click(selector, options) { return this.locator(selector).click(options); }
  fill(selector, value, options) { return this.locator(selector).fill(value, options); }
  press(selector, key, options) { return this.locator(selector).press(key, options); }
  type(selector, text, options) { return this.locator(selector).type(text, options); }
  hover(selector, options) { return this.locator(selector).hover(options); }
  focus(selector, options) { return this.locator(selector).focus(options); }
  check(selector, options) { return this.locator(selector).check(options); }
  uncheck(selector, options) { return this.locator(selector).uncheck(options); }
  selectOption(selector, values, options) { return this.locator(selector).selectOption(values, options); }
  getAttribute(selector, name, options) { return this.locator(selector).getAttribute(name, options); }
  textContent(selector, options) { return this.locator(selector).textContent(options); }
  innerText(selector, options) { return this.locator(selector).innerText(options); }
  inputValue(selector, options) { return this.locator(selector).inputValue(options); }
  isVisible(selector) { return this.locator(selector).isVisible(); }
  isHidden(selector) { return this.locator(selector).isHidden(); }
  isEnabled(selector, options) { return this.locator(selector).isEnabled(options); }
  isChecked(selector, options) { return this.locator(selector).isChecked(options); }
}

export class IsolatedPage {
  #dom;
  #driver;

  constructor(dom, driverPage) {
    this.#dom = dom;
    this.#driver = driverPage;
  }

  get [DRIVER]() { return this.#driver; }
  get mouse() { return recipeInputDevice(countedDevice(typeof this.#driver?.page === 'function' ? this.#driver.page() : this.#driver, 'mouse')); }
  get keyboard() { return recipeInputDevice(countedDevice(typeof this.#driver?.page === 'function' ? this.#driver.page() : this.#driver, 'keyboard')); }
  get touchscreen() { return recipeInputDevice(this.#driver.touchscreen); }
  mainFrame() { return this.#dom.frame(this.#driver.mainFrame()); }
  frames() { return this.#driver.frames().map(frame => this.#dom.frame(frame)); }
  url() { return this.#driver.url(); }
  context() { return this.#driver.context(); }
  isClosed() { return this.#driver.isClosed(); }
  viewportSize() { return this.#driver.viewportSize(); }
  waitForTimeout(ms) { return sleep(ms); }
  waitForLoadState(...args) { return this.#driver.waitForLoadState(...args); }
  waitForURL(...args) { return this.#driver.waitForURL(...args); }
  waitForEvent(...args) { return this.#driver.waitForEvent(...args); }
  on(...args) { this.#driver.on(...args); return this; }
  once(...args) { this.#driver.once(...args); return this; }
  off(...args) { this.#driver.off(...args); return this; }
  removeListener(...args) { this.#driver.removeListener(...args); return this; }
  goto(...args) { return this.#driver.goto(...args); }
  reload(...args) { return this.#driver.reload(...args); }
  goBack(...args) { return this.#driver.goBack(...args); }
  goForward(...args) { return this.#driver.goForward(...args); }
  screenshot(...args) { return this.#driver.screenshot(...args); }
  bringToFront(...args) { return this.#driver.bringToFront(...args); }

  evaluate(fn, arg) { return this.mainFrame().evaluate(fn, arg); }
  evaluateHandle(fn, arg) { return this.mainFrame().evaluateHandle(fn, arg); }
  title() { return this.mainFrame().title(); }
  content() { return this.mainFrame().content(); }
  locator(selector, options) { return this.mainFrame().locator(selector, options); }
  $(selector) { return this.mainFrame().$(selector); }
  $$(selector) { return this.mainFrame().$$(selector); }
  $eval(selector, fn, arg) { return this.mainFrame().$eval(selector, fn, arg); }
  $$eval(selector, fn, arg) { return this.mainFrame().$$eval(selector, fn, arg); }
  waitForSelector(selector, options) { return this.mainFrame().waitForSelector(selector, options); }
  click(selector, options) { return this.mainFrame().click(selector, options); }
  fill(selector, value, options) { return this.mainFrame().fill(selector, value, options); }
  press(selector, key, options) { return this.mainFrame().press(selector, key, options); }
  type(selector, text, options) { return this.mainFrame().type(selector, text, options); }
  hover(selector, options) { return this.mainFrame().hover(selector, options); }
  focus(selector, options) { return this.mainFrame().focus(selector, options); }
  check(selector, options) { return this.mainFrame().check(selector, options); }
  uncheck(selector, options) { return this.mainFrame().uncheck(selector, options); }
  selectOption(selector, values, options) { return this.mainFrame().selectOption(selector, values, options); }
  getAttribute(selector, name, options) { return this.mainFrame().getAttribute(selector, name, options); }
  textContent(selector, options) { return this.mainFrame().textContent(selector, options); }
  innerText(selector, options) { return this.mainFrame().innerText(selector, options); }
  inputValue(selector, options) { return this.mainFrame().inputValue(selector, options); }
  isVisible(selector) { return this.mainFrame().isVisible(selector); }
  isEnabled(selector, options) { return this.mainFrame().isEnabled(selector, options); }
  isChecked(selector, options) { return this.mainFrame().isChecked(selector, options); }
}
