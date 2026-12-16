import { observeRecipeIdentity } from './apc-recipe-identity.mjs';
import { currentOp } from './apc-op-bounds.mjs';
import { fenceDeviceCalls, fencedDevice, inputBlockedError, inputFence } from './apc-input-fence.mjs';
import { commitGate } from './commit-press-guard.mjs';
import { heldModifiers, pasteKeyRefusal } from './pure/key-combination.mjs';

export class IsolatedDomError extends Error {

  constructor(code, message) {
    super(message);
    this.name = 'IsolatedDomError';
    this.code = code;
  }
}

// Guard the keyboard at the shared input boundary for isolated, raw-page and
// challenge views. Track modifiers on the device across its callers. Keep the
// driver's keyboard identity when possible and guard read-only devices too.
const PASTE_FENCED = Symbol.for('apc.pasteKeys.fenced');
const pasteGuards = new WeakMap();
export function pasteFenced(device) {
  if (!device || typeof device !== 'object' || device[PASTE_FENCED] === true) return device;
  if (pasteGuards.has(device)) return pasteGuards.get(device);
  const held = new Set();
  const keysOf = args => `${args[0] ?? ''}`;
  const refusal = { press: args => pasteKeyRefusal(keysOf(args), held), down: args => pasteKeyRefusal(keysOf(args), held), up: () => null,
    type: args => [...keysOf(args)].map(character => pasteKeyRefusal(character, held)).find(why => why !== null) ?? null };
  const guarded = (name, method, self, args) => {
    const why = refusal[name](args);
    if (why !== null) return Promise.reject(new IsolatedDomError('isolated_dom_refused', why));
    if (name === 'down') for (const modifier of heldModifiers(keysOf(args))) held.add(modifier);
    if (name === 'up') for (const modifier of heldModifiers(keysOf(args))) held.delete(modifier);
    return method.apply(self, args);
  };
  try {
    for (const name of Object.keys(refusal)) {
      const method = device[name];
      if (typeof method !== 'function') continue;
      Object.defineProperty(device, name, { configurable: true, writable: true, enumerable: false,
        value: function pasteFencedKey(...args) { return guarded(name, method, this, args); } });
    }
    Object.defineProperty(device, PASTE_FENCED, { value: true, configurable: true });
    return device;
  } catch {
    // (An empty target: a frozen device's own methods could not be answered for through a proxy of it. What a later
    // layer patches onto the guard in place, the input fence's per-call check, stands on that target and answers first.)
    const guard = new Proxy({ [PASTE_FENCED]: true }, { get(target, key) {
      if (Object.hasOwn(target, key)) return target[key];
      const value = Reflect.get(device, key, device);
      if (typeof value !== 'function') return value;
      return Object.hasOwn(refusal, key) ? (...args) => guarded(key, value, device, args) : value.bind(device);
    } });
    pasteGuards.set(device, guard);
    return guard;
  }
}

// Replay alone installs a tracker on the existing op context. No arguments,
// values, locators or replies are retained. The context still owns the fact
// that input completed; a submitted call without an answer stays uncertain.
const trackers = new WeakMap();
export function createRecipeInput(context) {
  let pending = 0, uncertain = false;
  const tracker = {
    get acted() { return context.acted ? true : pending || uncertain ? 'unknown' : false; },
    dispatch(work, confirmed) {
      context.check(); pending++;
      // Submit in the caller's turn, after its last abort check. Deferring
      // the call would create a new opportunity to dispatch after op end.
      let result;
      try { result = work(); }
      catch (error) { pending--; uncertain = true; throw error; }
      return Promise.resolve(result).then(value => {
        pending--;
        if (confirmed(value)) context.noteActed();
        return value;
      }, error => { pending--; uncertain = true; throw error; });
    },
  };
  trackers.set(context, tracker);
  return tracker;
}
export function dispatchRecipeInput(work, confirmed = () => true) {
  // PRESSHANG32: the isolated layer's input boundary (a press sent by protocol, a fill step, a prepared key, a driver
  // act, a navigation) refuses at once in an operation fenced after an abandoned move (apc-input-fence).
  const fence = inputFence();
  if (fence) return Promise.reject(inputBlockedError(fence));
  const tracker = trackers.get(currentOp());
  // Optional local metadata sample, after every existing fence/admission wait
  // and immediately before the original input. Never reads or changes an act.
  const sample = currentOp()?.[Symbol.for('apc.freshnessBeforeInput')];
  const send = typeof sample === 'function' ? () => {
    try { sample(); } catch { /* unknown freshness cannot fail input */ }
    return work();
  } : work;
  // COMMITNEAR34 (FC-0303): in a commit context every dispatch waits for the commit guard (src/commit-press-guard.mjs),
  // which reads the chosen control's name fresh just before it goes; refused, nothing is sent. Outside one, as before.
  const gate = commitGate('dispatch');
  if (gate !== null) return gate.then(refused => {
    if (refused) throw refused;
    const late = inputFence();
    if (late) throw inputBlockedError(late);
    return tracker ? tracker.dispatch(send, confirmed) : send();
  });
  return tracker ? tracker.dispatch(send, confirmed) : send();
}
export function recipeInputDevice(device) {
  // (PRESSHANG32: the device's input methods check the operation's fence at each call, so one fetched before an
  // abandoned move refuses after it too; fetched in a fenced operation, it refuses at once.)
  fenceDeviceCalls(device);
  if (device && inputFence()) return fencedDevice(device);
  if (!device || !trackers.has(currentOp())) return device;
  return observeRecipeIdentity(device, { dispatch: dispatchRecipeInput, device: {} });
}
// A raw driver cannot expose its internal dispatch point. Observe its public
// input methods in place; returned objects keep the runtime's native identity.
export function recipeInputView(view) {
  if (!view) return view;
  const keyboard = view.keyboard;
  const guardedKeyboard = pasteFenced(keyboard);
  if (guardedKeyboard !== keyboard) {
    const descriptor = Object.getOwnPropertyDescriptor(view, 'keyboard');
    Object.defineProperty(view, 'keyboard', {
      configurable: descriptor?.configurable ?? true,
      enumerable: descriptor?.enumerable ?? true,
      writable: descriptor?.writable ?? true,
      value: guardedKeyboard,
    });
  }
  if (!trackers.has(currentOp())) return view;
  return observeRecipeIdentity(view, { dispatch: dispatchRecipeInput });
}
