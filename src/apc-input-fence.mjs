// One operation's input fence (PRESSHANG32, 2 Nov 2026).
//
// A press whose pre-press movement could not finish is abandoned
// (input_blocked): what the driver did with it is unknown. From then on the
// same operation delivers no input at all — no press, no pointer move, no key,
// no typing, no wheel — whichever caller asks for it: each refuses at once with
// input_blocked, without touching the browser. Reads go on (they deliver no
// input). The fence belongs to the operation's own context (the root of an
// attempt's chain), never to the process: another operation is not fenced,
// and the fence goes with its operation when that ends.
//
// Plain data: no page, no browser.
import { currentOp } from './apc-op-bounds.mjs';
import { commitGate } from './commit-press-guard.mjs';

export const INPUT_BLOCKED_MESSAGE = 'the press could not be delivered: pointer movement did not finish before the operation ended';
const FENCED_MESSAGE = 'input was abandoned earlier in this operation: no further input is delivered in it';

const fences = new WeakMap();
// The operation an attempt (Object.create of its context) belongs to.
const rootOf = op => {
  let root = op;
  for (let above = Object.getPrototypeOf(root); above && above !== Object.prototype; above = Object.getPrototypeOf(root)) root = above;
  return root;
};

export class InputBlockedError extends Error {
  constructor(message, fence = null) {
    super(message);
    this.name = 'InputBlockedError';
    this.code = 'input_blocked';
    this.fence = fence;
  }
}

/**
 * Fences the operation's input (default: the current one). `detail` says what
 * was abandoned: `error`, and `inputBlocked` (the layer the abandoned move was
 * aimed at). The first word on each field stands. Null outside an operation.
 */
export function fenceInput(detail = {}, op = currentOp()) {
  if (!op || typeof op !== 'object') return null;
  const root = rootOf(op);
  const was = fences.get(root) ?? {};
  const fence = Object.freeze({ ...Object.fromEntries(Object.entries(detail).filter(([, value]) => value !== undefined)), ...was });
  fences.set(root, fence);
  return fence;
}

/** The operation's fence, or null (none, or outside an operation). */
export function inputFence(op = currentOp()) {
  return op && typeof op === 'object' ? fences.get(rootOf(op)) ?? null : null;
}

/** The error a fenced input answers with. */
export function inputBlockedError(fence = inputFence()) {
  return new InputBlockedError(fence?.error ?? FENCED_MESSAGE, fence);
}

// COMMITNEAR34 (FC-0303): in a commit context a press waits for the commit guard (src/commit-press-guard.mjs), which
// reads the chosen control's name fresh just before the input goes; refused, nothing is sent. Outside one, `deliver`
// is called at once, as before.
const afterCommitGate = (name, args, deliver) => {
  const gate = commitGate(name, args);
  if (gate === null) return deliver();
  return gate.then(refused => {
    if (refused) throw refused;
    const fence = inputFence();
    if (fence) throw inputBlockedError(fence);
    return deliver();
  });
};

// The input methods of the driver's devices; anything else (a property, a
// method that delivers nothing) passes through untouched.
const GUARDED = Object.freeze({
  mouse: new Set(['move', 'down', 'up', 'click', 'dblclick', 'wheel']),
  keyboard: new Set(['down', 'up', 'press', 'type', 'insertText']),
  touchscreen: new Set(['tap']),
});
// (A device of unknown kind: every input method of any of them.)
const ANY = new Set(Object.values(GUARDED).flatMap(names => [...names]));
const guardedDevices = new WeakMap();

/**
 * The device as a fenced operation's page modules are handed it (the isolated
 * layer's devices, through recipeInputDevice): each input method refuses at
 * once in a fenced operation, else is the device's own call (same arguments,
 * same promise, same timing). The device object itself is never changed: code
 * that holds it directly, and every unfenced operation, sees it as it is.
 */
export function fencedDevice(device, kind = null) {
  if (!device || typeof device !== 'object' || (kind !== null && !GUARDED[kind])) return device;
  const names = kind === null ? ANY : GUARDED[kind];
  const byKind = guardedDevices.get(device) ?? new Map();
  guardedDevices.set(device, byKind);
  let guarded = byKind.get(names);
  if (!guarded) {
    guarded = new Proxy(device, {
      get(target, key) {
        const value = Reflect.get(target, key, target);
        if (typeof value !== 'function') return value;
        if (!names.has(key)) return value.bind(target);
        return function fencedInput(...args) {
          const fence = inputFence();
          if (fence) return Promise.reject(inputBlockedError(fence));
          return afterCommitGate(key, args, () => value.apply(target, args));
        };
      },
    });
    byKind.set(names, guarded);
  }
  return guarded;
}

// Marks a device whose input methods check the fence at each call.
const CALL_FENCED = Symbol.for('apc.inputFence.calls');

/**
 * The same device, its input methods checking the fence at each call: one
 * fetched while its operation was unfenced refuses too once a move in that
 * operation is abandoned. Patched in place once (the object keeps its
 * identity, as the layer's counting does); unfenced, each call is the
 * method's own (same arguments, same result, same timing).
 */
export function fenceDeviceCalls(device) {
  if (!device || typeof device !== 'object' || device[CALL_FENCED] === true) return device;
  for (const name of ANY) {
    const method = device[name];
    if (typeof method !== 'function') continue;
    try {
      Object.defineProperty(device, name, { configurable: true, writable: true, enumerable: false, value: function fencedCall(...args) {
        const fence = inputFence();
        if (fence) return Promise.reject(inputBlockedError(fence));
        return afterCommitGate(name, args, () => method.apply(this, args));
      } });
    } catch { /* a sealed device keeps its methods; the fetch-time check still holds */ }
  }
  try { Object.defineProperty(device, CALL_FENCED, { value: true, configurable: true }); } catch { /* sealed */ }
  return device;
}
